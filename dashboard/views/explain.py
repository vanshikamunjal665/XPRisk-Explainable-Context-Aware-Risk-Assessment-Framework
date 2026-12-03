"""Explainability: the stored explanation and recommendation, via GET /explanation/{id}.

The dashboard never rebuilds an explanation. It renders the API's, which the API
itself reconstructs from stored values without rescoring.
"""

from __future__ import annotations

import html

import streamlit as st

from dashboard.api_client import ApiError, XPRiskClient
from dashboard.components.ui import decision_line, header, show_api_error
from dashboard.state import deployment_picker
from dashboard.transforms import decision_reasons, derivation_rows, fix_rows, redact_text


def render(client: XPRiskClient) -> None:
    header("Explainability", "Why the deployment received its decision")
    deployment_id = deployment_picker(client, view="explain")
    if deployment_id is None:
        return
    try:
        with st.spinner("Loading the stored explanation…"):
            payload = client.get_explanation(deployment_id)
    except ApiError as exc:
        show_api_error(exc, base_url=client.base_url, what="the explanation")
        return
    render_explanation(payload)


def render_explanation(payload: dict, *, compact: bool = False) -> None:
    exp = payload.get("explanation") or {}
    rec = payload.get("recommendation") or {}

    st.markdown(f"### {exp.get('headline', '')}")
    st.markdown(decision_line(payload.get("score_decision"), payload.get("decision")), unsafe_allow_html=True)
    if payload.get("reconstructed"):
        st.caption("Reconstructed by the API from the stored assessment - nothing was re-scanned or re-scored.")

    st.markdown("#### Why this decision")
    for reason in decision_reasons(payload):
        st.markdown(f"- {reason}")

    st.markdown("#### Recommended action")
    st.info(rec.get("action") or "No action recorded.")
    for action in rec.get("coverage_actions") or []:
        st.warning(action)
    if compact:
        return

    st.write(rec.get("rationale", ""))
    if rec.get("context_note"):
        st.caption(rec["context_note"])
    if rec.get("unreachable_by_fixing"):
        st.error("Fixing the listed findings alone cannot reach the target decision in this context.")
    fixes = fix_rows(rec.get("findings_to_fix") or [])
    if fixes:
        m1, m2, m3 = st.columns(3)
        m1.metric("Current score", f"{rec.get('current_score', 0):.1f}")
        m2.metric(f"Target ({rec.get('target_decision')})", f"< {rec.get('target_threshold', 0):g}")
        if rec.get("projected_score") is not None:
            m3.metric("Projected after fixes", f"{rec['projected_score']:.1f}",
                      delta=f"{rec['projected_score'] - rec.get('current_score', 0):.1f}", delta_color="inverse")
        st.markdown("**Findings to fix, in order**")
        st.dataframe(fixes, width="stretch", hide_index=True)
    elif rec.get("target_decision") is None:
        st.success("No remediation required by the model.")

    st.markdown("#### Summary")
    st.write(redact_text(exp.get("summary", "")))

    st.markdown("#### Derivation")
    for row in derivation_rows(exp.get("derivation") or []):
        st.markdown(
            f'<div class="xp-step"><span class="xp-sn">{row["#"]}. {html.escape(row["step"])}</span> '
            f'&nbsp;→&nbsp; <b>{html.escape(str(row["value"]))}</b><br>'
            f'<code>{html.escape(str(row["expression"]))}</code></div>',
            unsafe_allow_html=True,
        )

    t1, t2 = st.tabs(["Finding contributors", "Context contributors"])
    with t1:
        rows = [{**c, "label": redact_text(c.get("label")), "location": redact_text(c.get("location"))}
                for c in exp.get("finding_contributors") or []]
        if rows:
            st.dataframe(rows, width="stretch", hide_index=True, column_config={
                "share_of_total": st.column_config.ProgressColumn("Share", min_value=0.0, max_value=1.0, format="percent"),
            })
        else:
            st.caption("No finding contributors.")
    with t2:
        st.dataframe(exp.get("context_contributors") or [], width="stretch", hide_index=True)
