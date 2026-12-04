"""Shared Streamlit rendering helpers: theme, badges, banners and error panels.

All visual constants come from :mod:`dashboard.transforms`, so SAFE, WARNING and
BLOCK look the same in every view, table and chart.
"""

from __future__ import annotations

import html
from typing import Any

import streamlit as st

from dashboard.api_client import ApiError, ApiUnavailable
from dashboard.service import Provenance
from dashboard.transforms import COVERAGE_COLORS, DECISION_COLORS, SEVERITY_COLORS

START_API = "python -m uvicorn backend.app.main:app --port 8000"
MIGRATE_DB = "python -m backend.app.database.init_db"

CSS = """
<style>
  .block-container { padding-top: 3.2rem; padding-bottom: 3rem; max-width: 1400px; }
  h1, h2, h3 { letter-spacing: -0.01em; }
  .xp-header { display:flex; align-items:baseline; gap:.75rem; margin-bottom:.25rem; }
  .xp-header .xp-title { font-size:1.65rem; font-weight:700; }
  .xp-header .xp-sub { opacity:.65; font-size:.95rem; }
  .xp-badge { display:inline-block; padding:.18rem .62rem; border-radius:999px; font-weight:700;
              font-size:.80rem; letter-spacing:.04em; color:#fff; vertical-align:middle; }
  .xp-badge.lg { font-size:1.05rem; padding:.32rem .95rem; }
  .xp-card { border:1px solid rgba(128,128,128,.28); border-radius:12px; padding:.9rem 1.05rem;
             background:rgba(128,128,128,.06); min-height:122px; margin-bottom:.6rem; }
  .xp-card .xp-k { font-size:.78rem; text-transform:uppercase; letter-spacing:.06em; opacity:.7; }
  .xp-card .xp-v { font-size:1.75rem; font-weight:700; line-height:1.25; margin-top:.15rem; }
  .xp-card .xp-n { font-size:.82rem; opacity:.7; margin-top:.2rem; }
  .xp-banner { border-radius:10px; padding:.75rem 1rem; margin:.4rem 0 1rem 0; border-left:6px solid; }
  .xp-banner .xp-bt { font-weight:700; letter-spacing:.03em; }
  .xp-banner.FIXTURE { background:rgba(217,119,6,.12); border-color:#D97706; }
  .xp-banner.MIXED   { background:rgba(217,119,6,.12); border-color:#D97706; }
  .xp-banner.REAL    { background:rgba(37,99,235,.10); border-color:#2563EB; }
  .xp-banner.NONE, .xp-banner.UNKNOWN { background:rgba(100,116,139,.12); border-color:#64748B; }
  .xp-step { border-left:3px solid rgba(128,128,128,.45); padding:.15rem 0 .55rem .85rem; margin-left:.35rem; }
  .xp-step .xp-sn { font-weight:700; text-transform:capitalize; }
  .xp-step code { font-size:.82rem; }
</style>
"""


def apply_theme() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def badge(value: str | None, *, large: bool = False, palette: dict[str, str] | None = None) -> str:
    text = value or "—"
    color = (palette or {**DECISION_COLORS, **COVERAGE_COLORS, **SEVERITY_COLORS}).get(text, "#64748B")
    size = " lg" if large else ""
    return f'<span class="xp-badge{size}" style="background:{color}">{html.escape(text)}</span>'


def decision_badge(decision: str | None, *, large: bool = False) -> str:
    return badge(decision, large=large, palette=DECISION_COLORS)


def header(title: str, subtitle: str = "") -> None:
    sub = f'<span class="xp-sub">{html.escape(subtitle)}</span>' if subtitle else ""
    st.markdown(f'<div class="xp-header"><span class="xp-title">{html.escape(title)}</span>{sub}</div>',
                unsafe_allow_html=True)


def card(label: str, value: Any, note: str = "", *, value_html: str | None = None) -> None:
    shown = value_html if value_html is not None else html.escape(str(value))
    note_html = f'<div class="xp-n">{html.escape(note)}</div>' if note else ""
    st.markdown(
        f'<div class="xp-card"><div class="xp-k">{html.escape(label)}</div>'
        f'<div class="xp-v">{shown}</div>{note_html}</div>',
        unsafe_allow_html=True,
    )


def provenance_banner(p: Provenance) -> None:
    st.markdown(
        f'<div class="xp-banner {p.kind}"><div class="xp-bt">{html.escape(p.title)}</div>'
        f"<div>{html.escape(p.message)}</div></div>",
        unsafe_allow_html=True,
    )


def decision_line(score_decision: str | None, decision: str | None) -> str:
    """'Score band X → final Y' as badges; the final decision is the larger one."""

    if score_decision and decision and score_decision != decision:
        return (f"Score band {decision_badge(score_decision)} &nbsp;→&nbsp; final "
                f"{decision_badge(decision, large=True)} <span style='opacity:.7'>(raised by coverage)</span>")
    return f"Final decision {decision_badge(decision, large=True)}"


def show_api_error(exc: ApiError, *, base_url: str, what: str = "data") -> None:
    """Explain an API failure in terms the user can act on."""

    if isinstance(exc, ApiUnavailable):
        st.error(f"**XPRisk API unavailable.** Could not load {what}: {exc.detail}.")
        st.caption(f"Start the API with `{START_API}`, or point `XPRISK_API_URL` at a running instance "
                   f"(currently `{base_url}`).")
    elif exc.status_code == 503:
        st.error(f"**The API is running but its database is unavailable or not migrated.** ({exc.detail})")
        st.caption(f"Create or upgrade the schema with `{MIGRATE_DB}`, then reload.")
    elif exc.status_code == 401:
        # The detail is the API's fixed message plus our hint; it never contains the token.
        st.error(f"**The XPRisk API requires a token.** Could not load {what}.")
        st.caption("Set `XPRISK_API_TOKEN` to the token the API was started with, then restart the dashboard. "
                   "The value is read from the environment only and is never shown here.")
    elif exc.status_code == 429:
        st.error("**Too many failed authentication attempts from this dashboard.** The API is refusing "
                 "requests for a short while.")
        st.caption("Check that `XPRISK_API_TOKEN` holds a valid, unexpired token, then retry in a minute.")
    elif exc.status_code == 404:
        st.warning(f"Not found: {exc.detail}.")
    elif exc.status_code == 409:
        st.warning(f"This assessment cannot be reconstructed: {exc.detail}")
    elif exc.status_code == 422:
        st.error(f"The API rejected the request: {exc.detail}")
    else:
        st.error(f"The API returned an error ({exc.status_code}): {exc.detail}")


def empty_state(message: str, hint: str = "") -> None:
    st.info(message)
    if hint:
        st.caption(hint)
