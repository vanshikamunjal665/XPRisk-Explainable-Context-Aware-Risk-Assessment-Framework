"""Navigation and selection state shared by the views.

The selected view and deployment live in ``st.session_state`` and are mirrored
into the URL (``?view=risk&deployment=7``), so a view can be bookmarked or
linked to.
"""

from __future__ import annotations

import streamlit as st

from dashboard.api_client import ApiError, XPRiskClient
from dashboard.components.ui import show_api_error
from dashboard.transforms import deployment_label

VIEWS = {
    "overview": "Overview",
    "history": "Deployment History",
    "findings": "Findings Explorer",
    "risk": "Risk Analysis",
    "explain": "Explainability",
    "analytics": "Historical Analytics",
    "assess": "New Assessment",
}
SLUG_BY_VIEW = {label: slug for slug, label in VIEWS.items()}
NAV_KEY = "nav"
DEPLOYMENT_KEY = "deployment_id"
PICKER_LIMIT = 200


def init_from_query_params() -> None:
    """Seed the session from the URL once per browser session."""

    if st.session_state.get("_initialised"):
        return
    st.session_state["_initialised"] = True
    params = st.query_params
    view_value = params.get("view", "")
    if isinstance(view_value, (list, tuple)):
        view_value = view_value[0] if view_value else ""
    view = VIEWS.get(view_value, None)
    if view:
        st.session_state[NAV_KEY] = view
    raw = params.get("deployment")
    if isinstance(raw, (list, tuple)):
        raw = raw[0] if raw else None
    if raw and raw.isdigit() and int(raw) > 0:
        st.session_state[DEPLOYMENT_KEY] = int(raw)


def sync_query_params() -> None:
    params = {"view": SLUG_BY_VIEW.get(st.session_state.get(NAV_KEY, ""), "overview")}
    if st.session_state.get(DEPLOYMENT_KEY):
        params["deployment"] = str(st.session_state[DEPLOYMENT_KEY])
    current = {}
    for key, value in dict(st.query_params).items():
        if isinstance(value, (list, tuple)):
            current[key] = value[0] if value else None
        else:
            current[key] = value
    if current != params:
        for key in ("view", "deployment"):
            if key in st.query_params:
                del st.query_params[key]
        for key, value in params.items():
            st.query_params[key] = value


def selected_deployment() -> int | None:
    return st.session_state.get(DEPLOYMENT_KEY)


def go_to(view: str, deployment_id: int | None = None) -> None:
    """Button callback: switch view (and optionally the selected deployment)."""

    st.session_state[NAV_KEY] = view
    if deployment_id is not None:
        st.session_state[DEPLOYMENT_KEY] = int(deployment_id)


def _on_pick(key: str, options: dict[str, int]) -> None:
    choice = st.session_state.get(key)
    if choice in options:
        st.session_state[DEPLOYMENT_KEY] = options[choice]


def deployment_picker(client: XPRiskClient, *, view: str) -> int | None:
    """Select a stored deployment; the choice is shared by every view."""

    try:
        page = client.list_deployments(limit=PICKER_LIMIT)
    except ApiError as exc:
        show_api_error(exc, base_url=client.base_url, what="deployments")
        return None

    items = page.get("items", [])
    current = selected_deployment()
    if not items and current is None:
        st.info("No stored assessments yet. Create one in **New Assessment**, or with `POST /scan`.")
        return None

    options = {deployment_label(d): d["id"] for d in items}
    if current is not None and current not in options.values():
        options = {f"#{current} (selected)": current, **options}
    labels = list(options)
    index = next((i for i, lab in enumerate(labels) if options[lab] == current), 0)
    key = f"picker_{view}_{current}"
    st.selectbox(
        "Deployment",
        labels,
        index=index,
        key=key,
        on_change=_on_pick,
        args=(key, options),
        help=f"The {PICKER_LIMIT} most recent stored assessments. The selection is shared across views.",
    )
    chosen = options[st.session_state.get(key, labels[index])]
    st.session_state[DEPLOYMENT_KEY] = chosen
    if page.get("total", 0) > PICKER_LIMIT:
        st.caption(f"Showing the {PICKER_LIMIT} most recent of {page['total']}; older ones are reachable from "
                   "Deployment History or `?deployment=<id>`.")
    return chosen
