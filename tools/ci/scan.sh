#!/usr/bin/env bash
# ===========================================================================
# XPRisk CI scan wrapper (Sprint 6).
#
#   tools/ci/scan.sh SCANNER TARGET OUT_DIR
#
# Runs one scanner under a hard time limit, then always records the outcome
# with `python -m backend.app.cli record-scan`. OUT_DIR ends up holding
# status.json (always) and report.json (only when the scanner completed and
# its output parses). The script exits 0 whenever status.json was written,
# including when the scanner itself failed: the failure is carried in the
# status file and counts against scanner coverage in the evaluation job. It
# exits non-zero only if nothing could be recorded, which fails the job, and
# the evaluation job then treats the missing artifact as an operational error.
#
# Scanner exit codes treated as "completed":
#   gitleaks  0 (no leaks) or 1 (leaks found)
#   trivy     0 (run with --exit-code 0; findings never change the exit code)
#   checkov   0 (run with --soft-fail; failed checks never change the exit code)
#   sonarqube 0 (written by `cli sonarqube-issues`)
# 124/137 -> TIMEOUT, 126/127 -> UNAVAILABLE, anything else -> FAILED.
# A failed preparation step (XPRISK_PRESCAN_ERROR) is recorded as exit 125 -> FAILED.
#
# Environment:
#   PYTHON                 interpreter with the repository installed (default: python)
#   XPRISK_SCAN_TIMEOUT    seconds per scanner (default 600)
#   GITLEAKS_CONFIG        default fixtures/gitleaks/gitleaks.toml (real config, not a fixture)
#   TRIVY_SEVERITY         default CRITICAL,HIGH,MEDIUM,LOW
#   TRIVY_KIND             image (default) or fs
#   CHECKOV_FRAMEWORK      default terraform
#   CHECKOV                checkov executable (default: checkov)
#   SONAR_PROJECT_KEY      for sonarqube
#   XPRISK_NOT_CONFIGURED  non-empty: record NOT_CONFIGURED without running anything
#   XPRISK_PRESCAN_ERROR   non-empty: a preparation step failed (e.g. image build);
#                          record FAILED with this message without running the scanner
# ===========================================================================
set -uo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 SCANNER TARGET OUT_DIR" >&2
  exit 2
fi
scanner="$1"
target="$2"
out_dir="$3"
py="${PYTHON:-python}"
limit="${XPRISK_SCAN_TIMEOUT:-600}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
raw="$work/raw.json"
err="$work/stderr.txt"
: > "$err"
ok_codes="0"
version=""
stdout_to_raw=""

case "$scanner" in
  gitleaks)
    ok_codes="0,1"
    cmd=(gitleaks dir "$target" --config "${GITLEAKS_CONFIG:-fixtures/gitleaks/gitleaks.toml}"
         --report-format json --report-path "$raw" --redact --no-banner --exit-code 1)
    ;;
  trivy)
    cmd=(trivy "${TRIVY_KIND:-image}" --format json --output "$raw" --exit-code 0 --quiet
         --scanners vuln --severity "${TRIVY_SEVERITY:-CRITICAL,HIGH,MEDIUM,LOW}"
         --timeout "${limit}s" "$target")
    ;;
  checkov)
    stdout_to_raw=1
    # A file target (e.g. one Dockerfile) is scanned alone; a directory recursively.
    if [ -f "$target" ]; then target_flag=-f; else target_flag=-d; fi
    cmd=("${CHECKOV:-checkov}" "$target_flag" "$target" --framework "${CHECKOV_FRAMEWORK:-terraform}"
         -o json --soft-fail --quiet --compact)
    ;;
  sonarqube)
    cmd=("$py" -m backend.app.cli sonarqube-issues --project-key "${SONAR_PROJECT_KEY:-}"
         --scope "${SONAR_SCOPE:-}" --timeout "$limit" --output "$raw")
    ;;
  *)
    echo "unknown scanner: $scanner" >&2
    exit 2
    ;;
esac

record=("$py" -m backend.app.cli record-scan --scanner "$scanner" --target "$target" --out-dir "$out_dir")

if [ -n "${XPRISK_NOT_CONFIGURED:-}" ]; then
  echo "$scanner: not configured for this repository; recording NOT_CONFIGURED"
  exec "${record[@]}" --not-configured
fi

if [ -n "${XPRISK_PRESCAN_ERROR:-}" ]; then
  printf '%s\n' "$XPRISK_PRESCAN_ERROR" > "$err"
  # 125: the scan could not start. Not an "ok" code for any scanner (gitleaks
  # uses 1 for "leaks found"), so it is always recorded as FAILED.
  code=125
elif ! command -v "${cmd[0]}" >/dev/null 2>&1; then
  echo "${cmd[0]}: not found" > "$err"
  code=127
else
  case "$scanner" in
    gitleaks) version="$(gitleaks version 2>/dev/null | head -n1)" ;;
    trivy)    version="$(trivy --version 2>/dev/null | head -n1)" ;;
    checkov)  version="$("${CHECKOV:-checkov}" --version 2>/dev/null | tail -n1)" ;;
    sonarqube) version="SonarQube Web API" ;;
  esac
  echo "$scanner ${version:-(version unknown)}: scanning $target (limit ${limit}s)"
  if [ -n "$stdout_to_raw" ]; then
    timeout --kill-after=30 "$limit" "${cmd[@]}" > "$raw" 2> "$err"
  else
    timeout --kill-after=30 "$limit" "${cmd[@]}" 2> "$err"
  fi
  code=$?
fi

echo "$scanner exited $code"
if [ -s "$err" ]; then
  # Show the tail for the log; scanners run with redaction, and the CLI scrubs
  # known secret values before anything is written to status.json.
  tail -n 20 "$err" >&2
fi

report_args=()
if [ -f "$raw" ]; then
  report_args=(--report "$raw")
fi
"${record[@]}" --exit-code "$code" --ok-codes "$ok_codes" --stderr "$err" \
  --tool-version "${version:-unknown}" "${report_args[@]}"
