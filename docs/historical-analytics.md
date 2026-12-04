# Historical Security Analytics (Phase 17)

This page covers how XPRisk follows findings across stored assessments: which
assessments may be compared, what each lifecycle state means, where the history
is stored, and how it is exposed through the API and the dashboard.

> **Read this first.** A comparison is reliable only between *compatible,
> complete* assessments. **RESOLVED** means a finding was absent from a later
> assessment that is complete (FULL scanner coverage) and compatible with the
> one that reported it. That describes scanner output. **It does not prove a
> vulnerability is fixed.** For example, the scanner rule, the scanned image or
> the scanner's own database may have changed.

Code: `backend/app/services/history_service.py` (rules and lifecycle writes),
`backend/app/services/analytics_service.py` (reads),
`backend/app/api/analytics.py` (endpoints), `dashboard/views/analytics.py`
(dashboard). Tests: `tests/test_finding_lifecycle.py`,
`tests/test_api_analytics.py`, `tests/test_migrations.py`,
`tests/test_dashboard.py`.

## 1. Lifecycle states

Each finding of each processed assessment gets exactly one lifecycle event.
Findings are matched by their stable id (`findings.finding_uid`, finding-id
scheme `v2`) and scanner. The finding-id algorithm is unchanged by this phase.

| State | Meaning |
|---|---|
| `NEW` | Present now, absent from the compatible baseline, and never resolved before in this history |
| `PERSISTENT` | Present now and present in the compatible baseline |
| `RESOLVED` | Present in the compatible baseline, absent from this complete assessment. The event is attached to the later assessment |
| `RECURRING` | Present now, absent from the baseline, and RESOLVED earlier in this history. It is never reported as NEW, and each return increments `recurrence_count` |
| `UNKNOWN` | Present now, but this assessment could not be compared, so nothing can be said about the change. Applies to the first assessment of a history, to an assessment with no compatible earlier one, and to any incomplete or unrecordable assessment |

A finding that is merely **missing** from an assessment is never resolved on
that basis alone. It is resolved only when that assessment is complete and
compatible with the baseline that contained it.

Findings stored without a stable id (rows written before Sprint 3) are not
tracked. They are counted as `untracked` in the assessment's comparison counts.

## 2. Compatibility rules

All of these rules live in one place: `comparability_reasons()` and
`compatibility()` in `history_service.py`. The lifecycle processor and the
comparison endpoint both call them, and nothing else decides compatibility.

**An assessment is comparable at all** only if all of the following hold:

1. It is a complete record (`record_version` set). Rows stored before Sprint 3
   are not comparable.
2. `project`, `branch`, `assessment_source` (`scan`/`evaluate`) and
   `finding_id_scheme` are recorded. An empty branch counts as not recorded.
3. At least one scanner was selected, and coverage is `FULL`: every selected
   scanner finished `SUCCESS` or `NO_FINDINGS`.
4. A data origin (`REAL`/`FIXTURE`) is recorded for every selected scanner.

**Two comparable assessments are compatible** only if they:

* belong to the same **history stream**, which is the tuple
  `(project, branch, environment, assessment_source)`;
* use the same finding-id scheme. With different schemes, the same finding has
  different ids, so every finding would look NEW and every old one RESOLVED;
* have the same **scope**: the same selected scanners, each with the same data
  origin. As a result, REAL is never compared with FIXTURE, and adding or
  dropping a scanner starts a new comparison basis. A dropped scanner's
  findings are not reported as resolved.

Missing metadata is never guessed. Any missing field makes the assessment
`NOT_COMPARABLE`, its findings `UNKNOWN`, and the comparison row lists the
reason in plain words.

The **baseline** of an assessment is the most recent earlier assessment in its
stream (ordered by timestamp, then id) that is compatible with it. Incomplete
assessments in between are skipped, so they neither resolve findings nor break
the chain.

### Why incomplete coverage cannot establish resolution

Coverage is PARTIAL or NONE when a selected scanner failed, timed out or was
unavailable. That scanner's findings are then absent because it produced
nothing, not because they went away. If absence were treated as resolution, a
broken Trivy step would "resolve" every container vulnerability and then report
them all as RECURRING on the next good run. For this reason:

* the incomplete assessment is `NOT_COMPARABLE`;
* none of its findings get a state other than `UNKNOWN`;
* nothing is resolved;
* the next complete assessment is compared with the last complete compatible
  one instead.

These cases are covered by
`test_an_incomplete_assessment_never_resolves_anything`,
`test_findings_of_an_incomplete_assessment_are_unknown`,
`test_dropping_a_scanner_does_not_resolve_its_findings`, and
`test_a_failed_scanner_never_resolves_and_a_lower_score_is_not_an_improvement`.

## 3. Storage

Migration `0005` (from `0004`) is additive only. It does not modify any
existing column or row.

| Object | Purpose |
|---|---|
| `deployments.project` | Nullable `String(255)`. NULL means not recorded, and such rows are never compared. Existing rows keep NULL |
| `ix_deployments_stream` | `(project, branch, environment, assessment_source, timestamp)`: the order in which one stream is read |
| `assessment_comparisons` | One row per processed assessment (unique `deployment_id`). Holds `stream_key`, `status` (`COMPARED` / `NO_BASELINE` / `NOT_COMPARABLE`), `baseline_deployment_id`, `reasons` and per-state `counts` |
| `finding_lifecycle_events` | Append-only. One row per (assessment, tool, `finding_uid`) (unique): the state, the baseline, and a snapshot of severity, category, rule, resource and package (Trivy), plus the data origin and a reason |
| `finding_histories` | The current state per (stream, tool, data origin, `finding_uid`) (unique). Holds first and last seen (assessment and time), the resolution assessment and time, `times_resolved`, `recurrence_count`, and `awaiting_recurrence` |

Foreign keys point to `deployments.id`. Event and comparison rows cascade when
their assessment is deleted, and baseline and resolution references are set to
NULL. `stream_key` is the SHA-256 of the stream tuple.

The three tables are **derived data**. They are rebuilt from the immutable
assessments, so downgrading to `0004` drops them and nothing in the assessment
history is lost (`test_0005_adds_lifecycle_tables_and_preserves_existing_history`).

### Processing, idempotency and ordering

* `POST /scan` and `POST /risk/evaluate` process the new assessment after it is
  saved, in a **separate transaction**. If that step fails, the error is
  logged and the assessment is still stored and returned
  (`test_the_assessment_survives_a_lifecycle_failure_and_analytics_catches_up`).
* Every `/analytics` request first processes any stored assessment that has no
  comparison row yet (`HistoryService.process_pending`), oldest first. This is
  how pre-existing databases and failed steps catch up. It means a read request
  may write derived rows, but it never changes an assessment.
* Each assessment is processed in one transaction, so a failure leaves nothing
  behind (`test_a_failure_mid_processing_leaves_nothing`).
* Processing an assessment again is a no-op. The unique keys reject duplicates,
  and a concurrent duplicate is treated as already done
  (`test_processing_twice_writes_nothing_new`).
* If an assessment arrives with a timestamp older than one already processed in
  its stream, that stream's derived rows are deleted and rebuilt in order. The
  result is identical to in-order processing
  (`test_an_out_of_order_assessment_rebuilds_its_stream`,
  `test_a_rebuild_reproduces_in_order_processing`). Other streams are not
  touched, and old assessments are not reprocessed otherwise.

### Recording the project

`project` is optional on `POST /scan` and `POST /risk/evaluate`. It must be
1-255 characters with no leading or trailing whitespace. The CLI's `evaluate`
command takes `--project`, which defaults to `GITHUB_REPOSITORY`, so CI runs
record `owner/repo` automatically. If no project is sent, the assessment is
stored as before but is never compared.

## 4. API

All endpoints are `GET`, are mounted under the Phase 13 guard, and need a token
with the `read` scope whenever authentication is configured. A `write`-only
token gets 403. A missing, unknown or expired token gets 401. Every route is
checked by `test_analytics_requires_a_valid_read_token` and
`test_no_route_escapes_the_check`.

| Endpoint | Returns |
|---|---|
| `GET /analytics/overview` | Assessment count, count without a project, comparison-status counts, current-state counts, event totals, data-origin counts, known projects, and the latest assessment with its comparison reasons. Includes `empty` and `message` for an empty history |
| `GET /analytics/findings/lifecycle` | The `finding_histories` projection, paginated, plus per-state counts. Filters: `state`, `tool`, `severity`, `category`, `data_origin`, `project`, `branch`, `environment`, `source` |
| `GET /analytics/findings/new` · `/resolved` · `/recurring` | Lifecycle events of that state, newest first, paginated, with `by_tool` counts. Filters as above plus `deployment_id`, `since` and `until` |
| `GET /analytics/risk-trends` | Per assessment (newest first): risk score, base score, uplift, both decisions, coverage, data origin, `assessment_state`, comparison status, lifecycle counts, and a `change` object |
| `GET /analytics/scanners` | Per scanner: run status counts, data origins, lifecycle event counts, unresolved findings by severity, a breakdown (Trivy by package; Checkov, Gitleaks and SonarQube by rule), and the run history |
| `GET /analytics/assessments/{id}/comparison` | The stored lifecycle result for an assessment against its baseline. With `?against=<id>`, it compares against that assessment instead, computed on read with nothing written. Incompatible pairs return `compatible: false`, the reasons, and no groups |

Pagination uses `limit` (1-1000, default 100) and `offset`. Invalid enum
values, empty strings, an inverted date range and out-of-range ids return 422.
An unknown assessment id returns 404.

### Honesty rules in the responses

* **Missing is not zero.** A scanner that was never selected is reported as
  `data: "NO_DATA"`, with `null` counts.
* **`assessment_state`** separates the cases that a bare finding count of 0
  would blur together:

  | Value | Meaning |
  |---|---|
  | `FINDINGS` | Complete coverage, findings reported |
  | `NO_FINDINGS` | Complete coverage, no findings |
  | `INCOMPLETE` | PARTIAL coverage |
  | `SCANNERS_UNAVAILABLE` | NONE coverage |
  | `NO_SCANNER_DATA` | No scanner was selected |
  | `NOT_RECORDED` | Stored before complete records |

* **A lower score is not automatically an improvement.**
  `change.direction` is `improved`, `worsened` or `unchanged` only when all of
  these hold:
  * the assessment was `COMPARED` with its baseline, which already guarantees
    the same stream, scope and FULL coverage;
  * exposure, change status and the risk-settings snapshot are also unchanged.

  Otherwise `direction` is `null` and `reason` says why
  (`test_a_context_change_is_not_called_an_improvement`).

## 5. Dashboard

The **Historical Analytics** view (`?view=analytics`) uses only the API client.
The test `test_the_dashboard_imports_no_engine_scanner_or_storage_code` guards
this. The view has project, branch and environment filters, and a section
switcher. Only the selected section calls the API.

| Section | Shows |
|---|---|
| Overview | Comparison-status cards, current-state and event charts, the latest assessment, and why it was not compared |
| Risk trends | Score chart, plus a table with base score, uplift, coverage, assessment state, origin and the change label |
| Finding lifecycle | Filter by state, scanner and severity; first and last seen; resolutions and recurrences; paginated; recent new, resolved and recurring events |
| Scanner analytics | Per-scanner summary, with "no data" kept distinct from zero; severity and breakdown charts; run history |
| Assessment comparison | Changes since the baseline or against a chosen assessment. Incompatible pairs list their reasons instead of a diff |

## 6. Provenance

* REAL and FIXTURE findings are kept in separate histories (scope rule and
  `finding_histories.data_origin`). Every event and history row carries its
  origin.
* The overview reports how many tracked findings come from FIXTURE data.

## 7. Known limitations

* **Rows without a project are never compared.** This includes every row
  stored before `0005`. They show as `NOT_COMPARABLE` with the reason
  "no project recorded". No project is ever back-filled or guessed.
* **RESOLVED is about scanner output.** See the note at the top of this page.
  A rule or vulnerability-database change can make a finding disappear without
  any fix.
* **Identity is the stable finding id.** If a finding's identity fields change
  (for example, it moves to another line for Gitleaks), it shows as one RESOLVED
  and one NEW finding.
* **Comparisons computed on read** (`?against=`) report NEW, PERSISTENT and
  RESOLVED only. RECURRING needs the stream's history, so it appears only in
  stored results.
* **The scanner status history** reads the JSON status maps of at most `limit`
  recent assessments (default 200, maximum 1000) in Python. `truncated` says
  when more matched. All other counts are SQL `GROUP BY` queries.
* **Reads can write.** Catch-up processing runs on the first analytics request
  after new assessments arrive. On a large pre-existing database, that first
  request takes longer.
* **No retention policy.** Events accumulate with assessments.
* **SQLite foreign keys** are declared but, as with the rest of the schema, not
  enforced by the application's SQLite engine. PostgreSQL enforces them.
  `test_foreign_keys_reject_orphans_and_cascade_on_delete` checks both by
  enabling the SQLite pragma on its own connection.
