"""Risk Analysis: the stored score, both decisions, context uplift and contributions."""

from __future__ import annotations

import streamlit as st

from dashboard.api_client import ApiError, XPRiskClient
from dashboard.components import charts
from dashboard.components.ui import badge, card, decision_badge, decision_line, header, show_api_error
from dashboard.state import deployment_picker
from dashboard.transforms import (
    CATEGORIES, SEVERITY_COLORS, SEVERITY_ORDER, contribution_rows, context_rows, fmt_score, is_saturated,
    offset_for, ordered_counts, page_count, showing,
)

PAGE_SIZE = 50


def render(client: XPRiskClient) -> None:
    header("Risk Analysis", "How the stored score was produced")
    deployment_id = deployment_picker(client, view="risk")
    if deployment_id is None:
        return

    page_key = f"r_page_{deployment_id}"
    st.session_state.setdefault(page_key, 1)
    page = int(st.session_state[page_key])
    try:
        with st.spinner("Loading risk analysis…"):
            risk = client.get_risk(deployment_id, limit=PAGE_SIZE, offset=offset_for(page, PAGE_SIZE))
    except ApiError as exc:
        show_api_error(exc, base_url=client.base_url, what="the risk analysis")
        return

    st.markdown(decision_line(risk["score_decision"], risk["decision"]), unsafe_allow_html=True)
    st.write("")
    uplift = risk.get("uplift") or {}
    c = st.columns(5)
    with c[0]:
        card("Risk score", f"{fmt_score(risk['risk_score'])} / 100", f"unrounded {risk['risk_score_unrounded']:.4f}")
    with c[1]:
        card("Score decision", "", "the score's band", value_html=decision_badge(risk["score_decision"], large=True))
    with c[2]:
        card("Final decision", "", "after coverage", value_html=decision_badge(risk["decision"], large=True))
    with c[3]:
        card("Base score", fmt_score(risk["base_score"]), f"from {risk['total_raw']:.1f} raw units")
    with c[4]:
        capped = uplift.get("was_capped")
        note = f"capped (uncapped ×{uplift.get('uncapped_multiplier', 0):.3f})" if capped else "product of context factors"
        card("Context uplift", f"×{uplift.get('capped_multiplier', 1):.4f}", note)

    if is_saturated(risk):
        st.warning(
            f"**Score saturation.** {risk['total_raw']:.0f} raw units is past the top score anchor, so the base "
            "score is pinned at 100 and context cannot move it. This reads BLOCK in every context - a measured "
            "limitation of the model (docs/risk-model.md §7.5), not a bug."
        )

    left, right = st.columns([2, 3])
    thresholds = risk.get("thresholds") or {}
    with left:
        st.plotly_chart(charts.score_gauge(risk["risk_score"], thresholds, risk["decision"]), width="stretch")
        edges = risk.get("distance_to_edges") or {}
        st.caption(
            f"Thresholds: SAFE below {thresholds.get('safe', 0):g}, WARNING below {thresholds.get('warning', 0):g}, "
            f"BLOCK otherwise. Distance from the SAFE edge {edges.get('from_safe_edge', 0):+.1f}, "
            f"from the WARNING edge {edges.get('from_warning_edge', 0):+.1f}."
        )
    with right:
        st.markdown("**Deployment context**")
        st.dataframe(context_rows(risk.get("context") or {}, uplift), width="stretch", hide_index=True,
                     column_config={"multiplier": st.column_config.NumberColumn("Multiplier", format="×%.2f")})
        cov = risk.get("coverage") or {}
        if cov:
            st.markdown(f"**Scanner coverage** {badge(cov.get('level'))}", unsafe_allow_html=True)
            st.caption(f"{cov.get('reason')}. Minimum decision for this coverage: {cov.get('floor')}.")
            st.dataframe(cov.get("scanners", []), width="stretch", hide_index=True)

    b1, b2 = st.columns(2)
    with b1:
        st.plotly_chart(charts.bar(ordered_counts(risk.get("severity_breakdown"), SEVERITY_ORDER),
                                   "Findings by severity", SEVERITY_COLORS, height=260), width="stretch")
    with b2:
        st.plotly_chart(charts.bar(ordered_counts(risk.get("category_breakdown"), CATEGORIES),
                                   "Findings by category", height=260), width="stretch")

    st.subheader("Risk contributions")
    contributions = risk.get("contributions") or {}
    items = contributions.get("items", [])
    if not items:
        st.info("No findings, so no contributions: the score is 0 before context.")
        return
    rows = contribution_rows(items)
    total = contributions.get("total", len(items))
    pages = page_count(total, PAGE_SIZE)
    st.caption(f"Stored per-finding raw risk (severity weight × category multiplier), ranked. "
               f"Showing {showing(total, PAGE_SIZE, contributions.get('offset', 0), len(items))}.")
    st.plotly_chart(charts.contribution_bar(rows), width="stretch")
    st.dataframe(rows, width="stretch", hide_index=True, column_config={
        "share": st.column_config.ProgressColumn("Share of total", min_value=0.0, max_value=1.0, format="percent"),
        "raw_risk": st.column_config.NumberColumn("Raw risk", format="%.2f"),
    })
    if pages > 1:
        st.number_input("Contributions page", min_value=1, max_value=pages, step=1, key=page_key)
