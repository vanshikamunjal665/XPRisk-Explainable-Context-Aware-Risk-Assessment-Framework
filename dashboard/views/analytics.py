"""Historical Analytics (Phase 17): finding lifecycle and trends via ``/analytics``.

Everything here is read from the API. Lifecycle states and score directions
are the API's; the view never infers that a finding was fixed or that a lower
score is an improvement.
"""

from __future__ import annotations

import streamlit as st

from dashboard.api_client import ApiError, XPRiskClient
from dashboard.components import charts
from dashboard.components.ui import badge, card, empty_state, header, show_api_error
from dashboard.transforms import (
    ASSESSMENT_STATE_TEXT, ENVIRONMENTS, LIFECYCLE_COLORS, LIFECYCLE_STATES, SEVERITY_COLORS, SEVERITY_ORDER, TOOLS,
    analytics_trend_rows, event_rows, fmt_score, fmt_time, lifecycle_counts, lifecycle_rows, offset_for, ordered_counts,
    page_count, scanner_summary_rows, showing, trend_rows,
)

ALL = "All"
SECTIONS = ["Overview", "Risk trends", "Finding lifecycle", "Scanner analytics", "Assessment comparison"]
PAGE_SIZE = 50
CAVEAT = ("Comparisons are made only between complete (FULL coverage), compatible assessments of the same "
          "project, branch, environment and REAL/FIXTURE source. RESOLVED means a finding was absent from such a "
          "later assessment; it does not prove the vulnerability is fixed.")


def _filters(projects: list[str]) -> dict[str, str | None]:
    f = st.columns([1.4, 1.2, 1])
    project = f[0].selectbox("Project", [ALL, *projects], key="a_project")
    branch = f[1].text_input("Branch (exact)", key="a_branch", max_chars=255).strip()
    environment = f[2].selectbox("Environment", [ALL, *ENVIRONMENTS], key="a_env")
    return {"project": None if project == ALL else project, "branch": branch or None,
            "environment": None if environment == ALL else environment}


def render(client: XPRiskClient) -> None:
    header("Historical Analytics", "How findings and risk change across compatible assessments")
    st.caption(CAVEAT)
    try:
        projects = client.analytics_overview().get("projects", [])
    except ApiError as exc:
        show_api_error(exc, base_url=client.base_url, what="historical analytics")
        return
    filters = _filters(projects)
    section = st.radio("Section", SECTIONS, horizontal=True, key="a_section", label_visibility="collapsed")
    try:
        {"Overview": _overview, "Risk trends": _trends, "Finding lifecycle": _lifecycle,
         "Scanner analytics": _scanners, "Assessment comparison": _comparison}[section](client, filters)
    except ApiError as exc:
        show_api_error(exc, base_url=client.base_url, what=section.lower())


def _overview(client: XPRiskClient, filters: dict) -> None:
    data = client.analytics_overview(**filters)
    if data.get("empty"):
        empty_state(data.get("message") or "No stored assessments match these filters.",
                    "History appears once assessments are stored (New Assessment or POST /scan). Record the "
                    "project (`project` in the request, `--project` in the CLI) or nothing can be compared.")
        return
    status = data.get("comparison_status", {})
    cols = st.columns(4)
    with cols[0]:
        card("Assessments", f"{data['assessments']:,}", f"{data.get('assessments_without_project', 0)} without a project")
    with cols[1]:
        card("Compared", status.get("COMPARED", 0), "with a compatible baseline")
    with cols[2]:
        card("No baseline", status.get("NO_BASELINE", 0), "first of their history")
    with cols[3]:
        card("Not comparable", status.get("NOT_COMPARABLE", 0), "incomplete or unrecorded")

    left, right = st.columns(2)
    with left:
        st.plotly_chart(charts.bar(lifecycle_counts(data.get("current_states")), "Tracked findings by current state",
                                   LIFECYCLE_COLORS), width="stretch")
    with right:
        st.plotly_chart(charts.bar(lifecycle_counts(data.get("event_totals")), "Lifecycle events recorded",
                                   LIFECYCLE_COLORS), width="stretch")
    latest = data.get("latest")
    if latest:
        st.subheader("Latest assessment")
        st.markdown(
            f"#{latest['deployment_id']} · {fmt_time(latest['timestamp'])} · risk {fmt_score(latest['risk_score'])} "
            f"· coverage {badge(latest.get('coverage_level'))} · {latest.get('data_origin')} · "
            f"{ASSESSMENT_STATE_TEXT.get(latest.get('assessment_state'), latest.get('assessment_state'))}",
            unsafe_allow_html=True,
        )
        if latest.get("comparison_status") != "COMPARED":
            st.warning("Not compared with history: " + "; ".join(latest.get("comparison_reasons") or ["unknown"]))
    origins = data.get("data_origins") or {}
    if origins.get("FIXTURE"):
        st.info(f"{origins['FIXTURE']} tracked findings come from FIXTURE data; they are kept in a separate "
                "history and never compared with REAL scans.")


def _trends(client: XPRiskClient, filters: dict) -> None:
    data = client.analytics_risk_trends(limit=200, **filters)
    points = data.get("points", [])
    if not points:
        empty_state("No assessments match these filters.")
        return
    rows = trend_rows(reversed(points))
    if rows:
        st.plotly_chart(charts.trend_chart(rows, title="Risk score over time"), width="stretch")
    if data.get("total", 0) > len(points):
        st.caption(f"Showing the {len(points)} most recent of {data['total']} assessments.")
    st.caption("“improved”/“worsened” is shown only against a compatible baseline with unchanged context and risk "
               "settings; any other change says why it is not comparable.")
    st.dataframe(analytics_trend_rows(points), width="stretch", hide_index=True)


def _lifecycle(client: XPRiskClient, filters: dict) -> None:
    f = st.columns(3)
    state = f[0].selectbox("State", [ALL, *LIFECYCLE_STATES], key="a_state")
    tool = f[1].selectbox("Scanner", [ALL, *TOOLS], key="a_tool")
    severity = f[2].selectbox("Severity", [ALL, *SEVERITY_ORDER], key="a_sev")
    chosen = {"state": None if state == ALL else state, "tool": None if tool == ALL else tool,
              "severity": None if severity == ALL else severity}
    page_key = f"a_page_{state}_{tool}_{severity}_{sorted(filters.items())}"
    st.session_state.setdefault(page_key, 1)
    page = int(st.session_state[page_key])
    data = client.analytics_lifecycle(limit=PAGE_SIZE, offset=offset_for(page, PAGE_SIZE), **chosen, **filters)
    st.markdown(" ".join(f"{badge(k, palette=LIFECYCLE_COLORS)} {v}" for k, v in lifecycle_counts(data.get("counts"))),
                unsafe_allow_html=True)
    if data.get("total", 0) == 0:
        empty_state("No tracked findings match these filters.",
                    "Findings are tracked per project/branch/environment once an assessment records a project.")
        return
    pages = page_count(data["total"], PAGE_SIZE)
    st.caption(f"Showing {showing(data['total'], PAGE_SIZE, data['offset'], len(data['items']))} · page {page} of {pages}")
    st.dataframe(lifecycle_rows(data["items"]), width="stretch", hide_index=True)
    if pages > 1:
        st.number_input("Page", min_value=1, max_value=pages, key=page_key)

    st.subheader("Recent changes")
    kind = st.radio("Event list", ["new", "resolved", "recurring"], horizontal=True, key="a_events")
    events = client.analytics_events(kind, tool=chosen["tool"], limit=PAGE_SIZE, **filters)
    if not events.get("items"):
        empty_state(f"No {kind} findings recorded for these filters.")
    else:
        st.dataframe(event_rows(events["items"]), width="stretch", hide_index=True)


def _scanners(client: XPRiskClient, filters: dict) -> None:
    data = client.analytics_scanners(**filters)
    st.dataframe(scanner_summary_rows(data.get("scanners", [])), width="stretch", hide_index=True)
    if data.get("truncated"):
        st.caption(f"Statuses read from the {data['assessments_considered']} most recent of "
                   f"{data['assessments_matching']} assessments.")
    for s in data.get("scanners", []):
        with st.expander(f"{s['tool']}", expanded=False):
            if s.get("data") != "AVAILABLE":
                st.info(s.get("message") or "No data for this scanner.")
                continue
            left, right = st.columns(2)
            with left:
                st.plotly_chart(charts.bar(ordered_counts(s.get("open_by_severity"), SEVERITY_ORDER),
                                           "Unresolved findings by severity", SEVERITY_COLORS), width="stretch")
            with right:
                key = s.get("breakdown_by")
                pairs = [(str(b.get(key)), b.get("count", 0)) for b in s.get("breakdown") or []]
                if pairs:
                    st.plotly_chart(charts.bar(pairs, f"Top by {key}", horizontal=True), width="stretch")
                else:
                    st.caption(f"No unresolved findings to break down by {key}.")
            history = s.get("coverage_history") or []
            st.caption("Run history (newest first): " + ", ".join(
                f"#{h['deployment_id']} {h['status']}" for h in history[:20]))


def _comparison(client: XPRiskClient, filters: dict) -> None:
    c = st.columns(2)
    target = c[0].number_input("Assessment id", min_value=1, step=1, value=None, key="a_cmp_id")
    against = c[1].number_input("Compare against (optional; default: its recorded baseline)", min_value=1, step=1,
                                value=None, key="a_cmp_against")
    if not target:
        empty_state("Enter an assessment id to see what changed since its baseline.")
        return
    data = client.analytics_comparison(int(target), against=int(against) if against else None)
    base = data.get("baseline")
    st.markdown(f"**#{data['deployment']['deployment_id']}** vs "
                + (f"**#{base['deployment_id']}**" if base else "no baseline") + f" · status `{data.get('status')}`")
    if not data.get("compatible"):
        st.warning("These assessments are not compared:")
        for reason in data.get("reasons") or []:
            st.markdown(f"- {reason}")
        return
    st.caption(data.get("note", ""))
    for state, group in (data.get("groups") or {}).items():
        if group.get("total"):
            st.markdown(f"{badge(state, palette=LIFECYCLE_COLORS)} **{group['total']}**", unsafe_allow_html=True)
            st.dataframe(event_rows(group.get("items", [])), width="stretch", hide_index=True)
