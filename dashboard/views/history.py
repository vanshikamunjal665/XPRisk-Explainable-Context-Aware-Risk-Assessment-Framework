"""Deployment History: stored assessments via GET /deployments, with filters and inspection."""

from __future__ import annotations

from datetime import date, datetime, time, timezone

import streamlit as st

from dashboard.api_client import ApiError, XPRiskClient
from dashboard.components import charts
from dashboard.components.ui import card, decision_badge, decision_line, empty_state, header, provenance_banner, show_api_error
from dashboard.service import provenance
from dashboard.state import DEPLOYMENT_KEY, go_to
from dashboard.transforms import (
    DECISIONS, ENVIRONMENTS, deployment_label, finding_rows, fmt_score, fmt_time, history_rows, offset_for,
    page_count, showing, trend_rows,
)
from dashboard.views.explain import render_explanation

ALL = "All"
PAGE_SIZES = [25, 50, 100, 200]


def _bounds(start: date | None, end: date | None) -> tuple[datetime | None, datetime | None]:
    since = datetime.combine(start, time.min, tzinfo=timezone.utc) if start else None
    until = datetime.combine(end, time.max, tzinfo=timezone.utc) if end else None
    return since, until


def render(client: XPRiskClient) -> None:
    header("Deployment History", "Every stored assessment, newest first")

    f = st.columns([1, 1, 1.3, 1, 1, 0.8])
    environment = f[0].selectbox("Environment", [ALL, *ENVIRONMENTS], key="h_env")
    decision = f[1].selectbox("Decision", [ALL, *DECISIONS], key="h_dec")
    branch = f[2].text_input("Branch (exact)", key="h_branch", max_chars=255).strip()
    start = f[3].date_input("From", value=None, key="h_from", format="YYYY-MM-DD")
    end = f[4].date_input("To", value=None, key="h_to", format="YYYY-MM-DD")
    size = f[5].selectbox("Rows", PAGE_SIZES, key="h_size")
    if start and end and start > end:
        st.error("'From' must be on or before 'To'.")
        return
    since, until = _bounds(start, end)
    filters = dict(environment=None if environment == ALL else environment, branch=branch or None, since=since, until=until)

    page_key = f"h_page_{environment}_{decision}_{branch}_{start}_{end}_{size}"
    st.session_state.setdefault(page_key, 1)
    page = int(st.session_state[page_key])
    try:
        with st.spinner("Loading deployment history…"):
            listing = client.list_deployments(decision=None if decision == ALL else decision,
                                              limit=size, offset=offset_for(page, size), **filters)
            trend = client.trends(limit=1000, **filters)
    except ApiError as exc:
        show_api_error(exc, base_url=client.base_url, what="deployment history")
        return

    items = listing.get("items", [])
    filtered = decision != ALL or any(v for v in filters.values())
    if listing.get("total", 0) == 0:
        if filtered:
            empty_state("No stored assessments match these filters.")
        else:
            empty_state(
                "No stored deployments yet. The history is genuinely empty - this is not a loading failure.",
                "Assessments appear here once something writes them: **New Assessment** "
                "(POST /risk/evaluate) or POST /scan (README §17).",
            )
        return

    rows = trend_rows(trend.get("points", []), decision=None if decision == ALL else decision)
    if rows:
        st.plotly_chart(charts.trend_chart(rows, title="Historical risk scores"), width="stretch")
        if trend.get("truncated"):
            st.caption(f"Chart shows the {trend['count']} most recent of {trend['total_matching']} matching assessments.")

    pages = page_count(listing["total"], size)
    st.caption(f"Showing {showing(listing['total'], size, listing['offset'], len(items))} · page {page} of {pages}")
    st.dataframe(history_rows(items), width="stretch", hide_index=True, column_config={
        "risk_score": st.column_config.ProgressColumn("Risk score", min_value=0.0, max_value=100.0, format="%.1f"),
        "score_decision": st.column_config.TextColumn("Score band"),
        "decision": st.column_config.TextColumn("Final decision"),
    })
    if pages > 1:
        st.number_input("Page", min_value=1, max_value=pages, step=1, key=page_key)

    st.divider()
    labels = {deployment_label(d): d["id"] for d in items}
    current = st.session_state.get(DEPLOYMENT_KEY)
    options = ["— select an assessment —", *labels]
    index = next((i for i, lab in enumerate(options) if labels.get(lab) == current), 0)
    choice = st.selectbox("Inspect assessment", options, index=index, key=f"h_inspect_{page_key}")
    if choice in labels:
        st.session_state[DEPLOYMENT_KEY] = labels[choice]
        _inspect(client, labels[choice])


def _inspect(client: XPRiskClient, deployment_id: int) -> None:
    try:
        with st.spinner(f"Loading assessment #{deployment_id}…"):
            detail = client.get_deployment(deployment_id)
            findings = client.list_findings(deployment_id, limit=25)
    except ApiError as exc:
        show_api_error(exc, base_url=client.base_url, what=f"assessment #{deployment_id}")
        return

    st.markdown(f"### Assessment #{deployment_id}")
    provenance_banner(provenance(detail.get("data_origins"), source=detail.get("source")))
    st.markdown(decision_line(detail.get("score_decision"), detail.get("decision")), unsafe_allow_html=True)
    st.write("")
    c = st.columns(4)
    with c[0]:
        card("Risk score", fmt_score(detail.get("risk_score")), fmt_time(detail.get("timestamp")))
    with c[1]:
        ctx = detail.get("context") or {}
        card("Context", detail.get("environment"), f"{ctx.get('exposure') or detail.get('exposure') or '—'} · "
                                                   f"{ctx.get('change_status') or detail.get('change_status') or '—'}")
    with c[2]:
        card("Findings", detail.get("finding_count") if detail.get("finding_count") is not None else "—",
             f"coverage {detail.get('coverage_level') or '—'}")
    with c[3]:
        card("Source", detail.get("source") or "—", f"branch {detail.get('branch') or '—'} · commit {detail.get('commit_id') or '—'}")

    b = st.columns(3)
    b[0].button("Open in Findings Explorer", on_click=go_to, args=("Findings Explorer", deployment_id), key="h_go_f")
    complete = bool(detail.get("complete_record"))
    b[1].button("Open in Risk Analysis", on_click=go_to, args=("Risk Analysis", deployment_id), key="h_go_r",
                disabled=not complete)
    b[2].button("Open in Explainability", on_click=go_to, args=("Explainability", deployment_id), key="h_go_e",
                disabled=not complete)

    t1, t2 = st.tabs(["Findings", "Explanation"])
    with t1:
        items = findings.get("items", [])
        if items:
            st.caption(f"First {len(items)} of {findings['total']} findings. The Findings Explorer filters and pages them all.")
            st.dataframe(finding_rows(items), width="stretch", hide_index=True,
                         column_config={"reference": st.column_config.LinkColumn("Reference", display_text="open")})
        else:
            st.info("This assessment has no stored findings.")
    with t2:
        if not complete:
            st.warning("Stored before complete records (Sprint 3): its explanation cannot be reconstructed, and the "
                       "dashboard will not invent one.")
        else:
            try:
                render_explanation(client.get_explanation(deployment_id), compact=True)
            except ApiError as exc:
                show_api_error(exc, base_url=client.base_url, what="the explanation")
