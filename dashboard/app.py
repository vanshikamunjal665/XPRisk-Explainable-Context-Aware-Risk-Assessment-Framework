"""XPRisk Streamlit dashboard (Phase 14, Sprint 5).

Run the API, then the dashboard:

    python -m backend.app.database.init_db
    python -m uvicorn backend.app.main:app --port 8000
    python -m streamlit run dashboard/app.py

``XPRISK_API_URL`` (environment or Streamlit secrets) points the dashboard at
the API. Only local development falls back to ``http://127.0.0.1:8000``; in
production (Streamlit Community Cloud, or ``XPRISK_DASHBOARD_ENV=production``)
a missing or local URL stops the dashboard with a configuration error. See
``dashboard/api_client.py`` and ``docs/deployment.md``.

Architecture: the dashboard is an HTTP client of the XPRisk API and nothing
else. It never scores, thresholds, explains or touches the database; every
value on screen is what an API endpoint returned (``dashboard/api_client.py``).
Views: Overview, Deployment History, Findings Explorer, Risk Analysis,
Explainability, Historical Analytics (Phase 17) and New Assessment.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import streamlit as st  # noqa: E402

from dashboard import api_client  # noqa: E402
from dashboard.api_client import ApiError, ApiUnavailable  # noqa: E402
from dashboard.components.ui import apply_theme, header, show_api_error  # noqa: E402
from dashboard.state import NAV_KEY, VIEWS, init_from_query_params, sync_query_params  # noqa: E402
from dashboard.views import analytics, assess, explain, findings, history, overview, risk  # noqa: E402

RENDERERS = {
    "Overview": overview.render,
    "Deployment History": history.render,
    "Findings Explorer": findings.render,
    "Risk Analysis": risk.render,
    "Explainability": explain.render,
    "Historical Analytics": analytics.render,
    "New Assessment": assess.render,
}


def _sidebar_status(client: api_client.XPRiskClient) -> ApiError | None:
    """Show API health in the sidebar; return the error when the API cannot be reached."""

    try:
        health = client.health()
    except ApiError as exc:
        st.sidebar.error("API unreachable" if isinstance(exc, ApiUnavailable) else f"API error ({exc.status_code})")
        st.sidebar.caption(exc.detail)
        return exc
    db = health.get("database")
    if db == "ok":
        st.sidebar.success(f"API connected · {health.get('environment', '?')}")
    else:
        st.sidebar.warning(f"API up · database {db}")
    st.sidebar.caption(f"`{client.base_url}`")
    return None


def main() -> None:
    st.set_page_config(page_title="XPRisk Dashboard", page_icon="🛡️", layout="wide",
                       initial_sidebar_state="expanded")
    apply_theme()
    init_from_query_params()

    st.sidebar.markdown("## 🛡️ XPRisk")
    st.sidebar.caption("Explainable, context-aware deployment risk")
    st.sidebar.radio("View", list(VIEWS.values()), key=NAV_KEY, label_visibility="collapsed")
    st.sidebar.divider()

    try:
        client = api_client.client_from_env()
    except ValueError as exc:
        st.error(f"Dashboard misconfigured: {exc}")
        return
    unreachable = _sidebar_status(client)
    st.sidebar.caption("Requests carry `XPRISK_API_TOKEN` when it is set; the API requires a token outside "
                       "development and test (docs/api.md, Security).")

    if isinstance(unreachable, ApiUnavailable):
        # Every view needs the API; say so once instead of waiting on more failed connections.
        header(st.session_state[NAV_KEY])
        show_api_error(unreachable, base_url=client.base_url, what="this view")
    else:
        RENDERERS[st.session_state[NAV_KEY]](client)
    sync_query_params()


if __name__ == "__main__":
    main()
