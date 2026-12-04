"""Overview: totals, decision distribution, latest score, trends and coverage."""

from __future__ import annotations

import streamlit as st

from dashboard.api_client import ApiError, XPRiskClient
from dashboard.components import charts
from dashboard.components.ui import card, decision_badge, empty_state, header, show_api_error
from dashboard.state import go_to
from dashboard.transforms import DECISION_COLORS, DECISIONS, coverage_stats, fmt_score, fmt_time, trend_rows

RECENT = 200


def render(client: XPRiskClient) -> None:
    header("Overview", "Stored assessments at a glance")
    try:
        with st.spinner("Loading overview…"):
            everything = client.list_deployments(limit=1)
            totals = {d: client.list_deployments(decision=d, limit=1)["total"] for d in DECISIONS}
            recent = client.list_deployments(limit=RECENT)
            trend = client.trends(limit=500)
    except ApiError as exc:
        show_api_error(exc, base_url=client.base_url, what="the overview")
        return

    total = everything.get("total", 0)
    if total == 0:
        empty_state(
            "No assessments have been stored yet.",
            "Submit scanner reports in **New Assessment** (POST /risk/evaluate), or run POST /scan. "
            "Everything on this page is read from the API's stored assessments.",
        )
        return

    latest = recent["items"][0]
    cols = st.columns(5)
    with cols[0]:
        card("Total assessments", f"{total:,}", "stored deployments")
    for col, decision in zip(cols[1:4], DECISIONS):
        with col:
            share = f"{100 * totals[decision] / total:.0f}% of all" if total else ""
            card(decision, f"{totals[decision]:,}", share,
                 value_html=f'<span style="color:{DECISION_COLORS[decision]}">{totals[decision]:,}</span>')
    with cols[4]:
        card("Latest risk score", fmt_score(latest.get("risk_score")),
             f"#{latest['id']} · {fmt_time(latest.get('timestamp'))}",
             value_html=f"{fmt_score(latest.get('risk_score'))} {decision_badge(latest.get('decision'))}")
    unclassified = total - sum(totals.values())
    if unclassified:
        st.caption(f"{unclassified} stored assessment(s) have no recorded decision.")

    st.write("")
    left, right = st.columns([3, 2])
    with left:
        rows = trend_rows(trend.get("points", []))
        thresholds = _latest_thresholds(client, latest)
        if rows:
            st.plotly_chart(charts.trend_chart(rows, thresholds, "Deployment risk trend"), width="stretch")
            note = f"{trend['count']} most recent of {trend['total_matching']}" if trend.get("truncated") else f"{trend['count']} assessments"
            band = " Bands use the latest assessment's stored thresholds." if thresholds else ""
            st.caption(f"{note}, oldest first. Marker colour is the final decision, which coverage can raise "
                       f"above the score's band.{band}")
    with right:
        st.plotly_chart(charts.decision_donut(totals), width="stretch")

    st.subheader("Scanner coverage")
    stats = coverage_stats(recent["items"])
    c1, c2 = st.columns([2, 3])
    with c1:
        st.plotly_chart(charts.coverage_bar(stats["levels"]), width="stretch")
    with c2:
        incomplete = stats["incomplete_scanners"]
        if incomplete:
            st.plotly_chart(charts.bar(incomplete.items(), "Scanners that did not complete", horizontal=True,
                                       height=60 + 40 * len(incomplete)), width="stretch")
        else:
            st.success("Every selected scanner completed in the sampled assessments.")
    sampled = f"the {stats['sampled']} most recent assessments" if total > stats["sampled"] else "all assessments"
    unrec = f" {stats['unrecorded']} predate coverage records." if stats["unrecorded"] else ""
    st.caption(f"Coverage across {sampled}. PARTIAL raises the minimum decision to WARNING, NONE to BLOCK.{unrec}")

    st.button("Inspect the latest assessment", on_click=go_to, args=("Risk Analysis", latest["id"]))


def _latest_thresholds(client: XPRiskClient, latest: dict) -> dict | None:
    if not latest.get("complete_record"):
        return None
    try:
        return client.get_risk(latest["id"], limit=1).get("thresholds")
    except ApiError:
        return None
