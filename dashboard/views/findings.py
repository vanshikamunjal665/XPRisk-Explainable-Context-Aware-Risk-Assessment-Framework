"""Findings Explorer: a stored deployment's findings, filtered and paginated by the API."""

from __future__ import annotations

import streamlit as st

from dashboard.api_client import ApiError, XPRiskClient
from dashboard.components import charts
from dashboard.components.ui import header, show_api_error
from dashboard.state import deployment_picker
from dashboard.transforms import (
    CATEGORIES, SEVERITY_COLORS, SEVERITY_ORDER, TOOLS, finding_rows, offset_for, ordered_counts, page_count, showing,
)

ALL = "All"
PAGE_SIZES = [25, 50, 100, 250]


def render(client: XPRiskClient) -> None:
    header("Findings Explorer", "Normalized findings stored for a deployment")
    deployment_id = deployment_picker(client, view="findings")
    if deployment_id is None:
        return

    f1, f2, f3, f4 = st.columns([1, 1, 1, 1])
    tool = f1.selectbox("Scanner", [ALL, *TOOLS], key="f_tool")
    severity = f2.selectbox("Severity", [ALL, *SEVERITY_ORDER], key="f_sev")
    category = f3.selectbox("Category", [ALL, *CATEGORIES], key="f_cat")
    size = f4.selectbox("Rows per page", PAGE_SIZES, index=1, key="f_size")
    filters = dict(tool=None if tool == ALL else tool, severity=None if severity == ALL else severity,
                   category=None if category == ALL else category)

    # A new deployment or filter starts again at page 1.
    page_key = f"f_page_{deployment_id}_{tool}_{severity}_{category}_{size}"
    st.session_state.setdefault(page_key, 1)
    page = int(st.session_state[page_key])
    try:
        with st.spinner("Loading findings…"):
            result = client.list_findings(deployment_id, limit=size, offset=offset_for(page, size), **filters)
            pages = page_count(result["total"], size)
            if page > pages:
                page = pages
                st.session_state[page_key] = page
                result = client.list_findings(deployment_id, limit=size, offset=offset_for(page, size), **filters)
    except ApiError as exc:
        show_api_error(exc, base_url=client.base_url, what="findings")
        return

    breakdown = _severity_breakdown(client, deployment_id)
    if breakdown:
        st.plotly_chart(charts.bar(ordered_counts(breakdown, SEVERITY_ORDER), "All findings by severity",
                                   SEVERITY_COLORS, height=240), width="stretch")

    items = result.get("items", [])
    filtered = any(filters.values())
    if not items:
        st.info("No findings match these filters." if filtered else "This deployment has no stored findings.")
        return

    st.caption(f"Showing {showing(result['total'], size, result['offset'], len(items))} "
               f"{'matching ' if filtered else ''}findings · page {page} of {pages}")
    st.dataframe(
        finding_rows(items),
        width="stretch",
        hide_index=True,
        column_order=["severity", "tool", "rule", "target", "remediation", "reference", "origin",
                      "description", "finding_uid", "category"],
        column_config={
            "severity": st.column_config.TextColumn("Severity", width="small"),
            "rule": st.column_config.TextColumn("Rule / CVE"),
            "finding_uid": st.column_config.TextColumn("Finding ID", help="Stable XPRisk id (scheme v2)"),
            "target": st.column_config.TextColumn("Target", width="medium"),
            "description": st.column_config.TextColumn("Description", width="large"),
            "remediation": st.column_config.TextColumn("Remediation (scanner-supplied)", width="medium"),
            "reference": st.column_config.LinkColumn("Reference", display_text="open"),
            "origin": st.column_config.TextColumn("Origin", help="REAL scanner output or FIXTURE data"),
        },
    )
    if pages > 1:
        st.number_input("Page", min_value=1, max_value=pages, step=1, key=page_key)


def _severity_breakdown(client: XPRiskClient, deployment_id: int) -> dict | None:
    try:
        return client.get_risk(deployment_id, limit=1).get("severity_breakdown")
    except ApiError:
        return None  # legacy row (409) or transient: the table above still works
