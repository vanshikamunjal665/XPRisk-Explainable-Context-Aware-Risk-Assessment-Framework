"""New Assessment: submit scanner reports to POST /risk/evaluate.

A fourth, separate mode scans a public GitHub repository by URL through
POST /scan/repository: the backend downloads the repository and runs the real
scanners; nothing is scanned in the browser.

The server runs no scanner and reads no file; it scores the reports sent here
and stores the result. Presets are always sent as FIXTURE data. Uploaded
reports must be declared REAL or FIXTURE, with no default, and a report
identical to a repository fixture cannot be declared REAL.
"""

from __future__ import annotations

import streamlit as st

from dashboard.api_client import ApiError, ApiUnavailable, XPRiskClient
from dashboard.components.ui import badge, card, decision_badge, decision_line, header, provenance_banner, show_api_error
from dashboard.service import (
    FAILURE_STATUSES, FIXTURE_PRESETS, SCANNERS, ReportError, build_preset_request, build_upload_request,
    parse_report, provenance,
)
from dashboard.state import go_to
from dashboard.transforms import CHANGE_STATUSES, ENVIRONMENTS, EXPOSURES, derivation_rows, fmt_score

RESULT_KEY = "last_assessment"
PRESET_MODE = "Recorded fixture preset"
UPLOAD_MODE = "Upload scanner reports"
GITHUB_MODE = "Run GitHub Actions Assessment"
REPO_MODE = "Scan GitHub repository URL"
REPO_SCANNERS = ("gitleaks", "trivy", "checkov")
ORIGIN_LABELS = {
    "REAL": "REAL - output of an actual scanner run against this deployment",
    "FIXTURE": "FIXTURE - recorded, sample or test data",
}


def render(client: XPRiskClient) -> None:
    header("New Assessment", "Use fixtures, uploaded reports, or a verified GitHub Actions run")
    st.caption("Fixture and upload modes use the API's scanner parsers, risk engine and coverage policy. "
               "GitHub Actions mode runs the configured workflow and imports its verified reports.")

    mode = st.radio("Evidence source", [PRESET_MODE, UPLOAD_MODE, GITHUB_MODE, REPO_MODE], horizontal=True,
                    key="a_mode")
    with st.form("assessment"):
        c1, c2, c3 = st.columns(3)
        environment = c1.selectbox("Environment", ENVIRONMENTS, index=2, key="a_env")
        exposure = c2.selectbox("Exposure", EXPOSURES, index=1, key="a_exp")
        change_status = c3.selectbox("Change status", CHANGE_STATUSES, key="a_change")
        if mode != REPO_MODE:
            i1, i2 = st.columns(2)
            branch = i1.text_input("Branch (optional)", max_chars=255, key="a_branch")
            commit_id = i2.text_input("Commit (optional)", max_chars=255, key="a_commit")

        if mode == PRESET_MODE:
            preset = st.selectbox("Preset", list(FIXTURE_PRESETS), key="a_preset")
            st.markdown(f"Data origin: {badge('FIXTURE', palette={'FIXTURE': '#D97706'})} "
                        "<span style='opacity:.75'>fixed for presets - recorded output is never presented as a live scan</span>",
                        unsafe_allow_html=True)
            st.caption(FIXTURE_PRESETS[preset].note)
        elif mode == UPLOAD_MODE:
            st.markdown("**Scanner reports** - each file is the scanner's own JSON output, unchanged.")
            u = st.columns(len(SCANNERS))
            files = {s: u[i].file_uploader(s.capitalize(), type=["json"], key=f"a_file_{s}") for i, s in enumerate(SCANNERS)}
            origin = st.radio("Where do these reports come from?", list(ORIGIN_LABELS),
                              format_func=ORIGIN_LABELS.get, index=None, key="a_origin")
            f1, f2 = st.columns([2, 1])
            failed = f1.multiselect("Scanners that ran but did not complete (count against coverage)",
                                    SCANNERS, key="a_failed")
            failure_status = f2.selectbox("Failure status", FAILURE_STATUSES, key="a_failure_status")
        elif mode == GITHUB_MODE:
            scenario = st.selectbox(
                "GitHub Actions scenario",
                ["clean", "insecure", "app"],
                index=2,
                key="a_github_scenario",
            )
            st.info(
                "The backend dispatches the fixed repository workflow. GitHub credentials stay on the backend; "
                "scanner reports are imported only after the run and artifacts are verified."
            )
        else:
            repo_url = st.text_input("Public GitHub repository URL", max_chars=300,
                                     placeholder="https://github.com/owner/repository", key="a_repo_url")
            r1, r2 = st.columns([1, 2])
            repo_ref = r1.text_input("Branch, tag or commit (optional)", max_chars=255,
                                     placeholder="default branch", key="a_repo_ref")
            repo_scanners = r2.multiselect("Our Scanners", REPO_SCANNERS, default=list(REPO_SCANNERS),
                                           key="a_repo_scanners")
            st.info("The backend downloads the repository into temporary storage, runs Gitleaks, Trivy and "
                    "Checkov against it, then deletes it. Nothing from the repository is executed. Results are "
                    "labelled REAL only for scanners that actually ran and completed.")

        submitted = st.form_submit_button("Start Scan" if mode == REPO_MODE else "Run assessment", type="primary")

    if submitted:
        try:
            if mode == PRESET_MODE:
                body = build_preset_request(preset, environment=environment, exposure=exposure,
                                             change_status=change_status, branch=branch, commit_id=commit_id)
            elif mode == UPLOAD_MODE:
                uploads = {s: parse_report(f.getvalue(), filename=f.name) for s, f in files.items() if f is not None}
                body = build_upload_request(
                    uploads, data_origin=origin, environment=environment, exposure=exposure,
                    change_status=change_status, failed={s: failure_status for s in failed},
                    branch=branch, commit_id=commit_id, targets={s: f.name for s, f in files.items() if f is not None},
                )
            elif mode == GITHUB_MODE:
                body = {
                    "scenario": scenario,
                    "environment": environment,
                    "exposure": exposure,
                    "change_status": change_status,
                    "branch": branch,
                    "commit_id": commit_id or None,
                }
            else:
                if not repo_url.strip():
                    raise ReportError("Enter a GitHub repository URL.")
                if not repo_scanners:
                    raise ReportError("Select at least one scanner.")
                body = {
                    "repository_url": repo_url.strip(),
                    "ref": repo_ref.strip() or None,
                    "context": {"environment": environment, "exposure": exposure, "change_status": change_status},
                    **{s: s in repo_scanners for s in REPO_SCANNERS},
                }
        except ReportError as exc:
            st.error(str(exc))
            return
        try:
            if mode == GITHUB_MODE:
                with st.spinner("Dispatching GitHub Actions assessment…"):
                    job = client.start_github_assessment(body)
                st.session_state["github_assessment_job"] = job
                st.session_state.pop(RESULT_KEY, None)
            elif mode == REPO_MODE:
                with st.spinner("Downloading the repository and running the scanners - this can take minutes…"):
                    st.session_state[RESULT_KEY] = client.scan_repository(body)
            else:
                with st.spinner("Scoring and storing the assessment…"):
                    st.session_state[RESULT_KEY] = client.evaluate(body)
        except ApiError as exc:
            if mode == REPO_MODE and not isinstance(exc, ApiUnavailable) and exc.status_code != 401:
                # 403/404/413/429/502/503 here describe the repository or GitHub,
                # not the dashboard's token or the database, so show the API's reason.
                st.error(f"Repository scan failed: {exc.detail}")
            else:
                show_api_error(exc, base_url=client.base_url, what="the assessment")
            return

    if mode == GITHUB_MODE:
        job = st.session_state.get("github_assessment_job")
        if job:
            _github_status_fragment(client, int(job["id"]))

    result = st.session_state.get(RESULT_KEY)
    if result:
        render_result(result)


def _render_github_status(client: XPRiskClient, job_id: int) -> None:
    """Poll a durable job; Streamlit fragments refresh this every five seconds."""
    try:
        job = client.github_assessment_status(job_id)
    except ApiError as exc:
        show_api_error(exc, base_url=client.base_url, what="the GitHub assessment")
        return
    st.session_state["github_assessment_job"] = job
    st.caption(
        f"Repository: `{job.get('repository', '')}` · "
        f"Workflow: `{job.get('workflow', '')}` · "
        f"Branch/ref: `{job.get('branch') or job.get('ref', '')}`"
    )
    run_id = job.get("github_run_id")
    head_sha = job.get("head_sha")
    if run_id or head_sha:
        st.caption(
            f"Workflow run: `{run_id or 'not assigned yet'}` · "
            f"Commit: `{head_sha or 'not available yet'}`"
        )
    st.markdown(f"**GitHub Actions status:** `{job.get('status', 'UNKNOWN')}`")
    scanners = job.get("scanner_statuses") or {}
    if scanners:
        counts = job.get("scanner_finding_counts") or {}
        st.write(
            "Scanner results:",
            ", ".join(
                f"{name}: {value} ({int(counts.get(name, 0))} findings)"
                for name, value in scanners.items()
            ),
        )
    if job.get("error"):
        st.error(job["error"])
    if job.get("status") == "COMPLETED" and job.get("result"):
        st.session_state[RESULT_KEY] = job["result"]
    elif job.get("status") not in {"COMPLETED", "FAILED"}:
        st.caption("This panel polls the backend automatically. You can also refresh the page manually.")


def _github_status_fragment(client: XPRiskClient, job_id: int) -> None:
    fragment = getattr(st, "fragment", None)
    if fragment is None:
        _render_github_status(client, job_id)
    else:
        fragment(lambda: _render_github_status(client, job_id), run_every="5s")()


def render_result(result: dict) -> None:
    st.divider()
    st.markdown(f"### Assessment #{result['deployment_id']} stored")
    repo = result.get("repository")
    if repo:
        st.caption(f"Repository: [{repo.get('full_name')}]({repo.get('url')}) · ref `{repo.get('ref')}` · "
                   f"commit `{(repo.get('commit_sha') or '')[:12]}` · {repo.get('file_count', 0)} files scanned")
    provenance_banner(provenance(result.get("data_origins"), source=result.get("source")))
    st.markdown(decision_line(result.get("score_decision"), result.get("decision")), unsafe_allow_html=True)
    st.write("")

    coverage = result.get("coverage") or {}
    c = st.columns(4)
    with c[0]:
        card("Risk score", f"{fmt_score(result.get('risk_score'))} / 100", f"base {fmt_score(result.get('base_score'))}")
    with c[1]:
        card("Decision", "", f"score band {result.get('score_decision')}", value_html=decision_badge(result.get("decision"), large=True))
    with c[2]:
        card("Scanner coverage", "", coverage.get("reason", ""), value_html=badge(coverage.get("level")))
    with c[3]:
        card("Findings", result.get("finding_count", 0), ", ".join(f"{k} {v}" for k, v in (result.get("statuses") or {}).items()))

    for err in result.get("errors") or []:
        st.warning(f"{err.get('scanner')}: {err.get('status')} - {err.get('error') or 'no detail'}")

    exp = result.get("explanation") or {}
    rec = result.get("recommendation") or {}
    st.markdown(f"**{exp.get('headline', '')}**")
    st.write(exp.get("summary", ""))
    st.info(rec.get("action") or "")
    with st.expander("Derivation"):
        st.dataframe(derivation_rows(exp.get("derivation") or []), width="stretch", hide_index=True)

    b = st.columns(3)
    b[0].button("Risk Analysis", on_click=go_to, args=("Risk Analysis", result["deployment_id"]), key="a_go_r")
    b[1].button("Explainability", on_click=go_to, args=("Explainability", result["deployment_id"]), key="a_go_e")
    b[2].button("Findings Explorer", on_click=go_to, args=("Findings Explorer", result["deployment_id"]), key="a_go_f")
