# Calibration methodology and research limitations (Phase 19)

**Status: protocol defined, study not run.** Calibrating the risk model means
fitting its constants to observed outcomes. XPRisk has no labelled outcome data
(no record of which deployments were followed by a security incident), so no
weight, threshold or confidence interval in this repository has been fitted or
validated. This document specifies how the study must be run when such data
exists, what the repository already provides for it, and the limitations that
apply until then. It contains no results, and none should be inferred from it.

The model it calibrates is defined in [`risk-model.md`](risk-model.md); its
known weaknesses are §7 there, and the label-free comparative study is §9.

## 1. What is being calibrated

| Constant (default) | Setting | Calibrated by |
|---|---|---|
| Severity weights (CRITICAL 10, HIGH 7, MEDIUM 4, LOW 1, INFO 0) | `XPRISK_WEIGHT_*` | §4.2 fit |
| Category multipliers (secret 1.3, container 1.2, IaC 1.1, code 1.0) | `XPRISK_CATEGORY_*` | §4.2 fit |
| Context multipliers and the 1.6 uplift cap | `XPRISK_ENV_*`, `XPRISK_EXPOSURE_*`, `XPRISK_CHANGE_*`, `XPRISK_CONTEXT_UPLIFT_CAP` | §4.2 fit, stratified by context |
| Normalization anchors (`0:0,8:10,20:30,45:55,80:75,140:90,220:100`) | `XPRISK_SCORE_ANCHORS` | §4.3 monotone mapping |
| Decision thresholds (SAFE < 30, BLOCK >= 70) | `XPRISK_THRESHOLD_*` | §4.4, from a stated cost ratio |
| Severity floor (not implemented, `risk-model.md` §7.2) | none | §4.5 hypothesis test |

The exact setting names are those validated in `backend/app/config.py`.

## 2. Research questions

* **RQ1 (discrimination).** Does the XPRisk score rank deployments followed by
  an incident above those that were not, better than the severity-only (S) and
  CRITICAL-gate (G) baselines of the comparative study?
* **RQ2 (calibration).** Do fitted weights differ from the asserted defaults by
  more than their uncertainty?
* **RQ3 (context).** Does deployment context improve prediction once findings
  are accounted for? The comparative study showed that context moves scores but
  rarely decisions (`risk-model.md` §9.4); only outcomes can show whether that
  movement is informative.
* **RQ4 (severity floor).** Is a lone CRITICAL finding followed by incidents
  often enough to justify a floor?

## 3. Data

### 3.1 Unit and label

* **Unit of analysis:** one stored assessment of one deployment (a `deployments`
  row) with `assessment_source` `scan` or `evaluate` and `data_origin` REAL for
  every scanner. FIXTURE assessments are excluded, as they are from history
  comparisons.
* **Label:** 1 if a security incident attributable to the deployed change was
  recorded within a fixed window **W** after deployment, else 0. W and the
  incident definition (for example a confirmed exploitation, a credential
  rotation forced by exposure, or a security hotfix of the deployed artifact)
  must be fixed *before* the data is examined and stated in the report.
* **Exclusions, decided in advance:** assessments with coverage other than FULL
  (their score is incomplete by construction), assessments of changes that were
  never deployed (a BLOCK that held), and incidents with no traceable link to a
  deployment's commit.

The exclusion of blocked changes is a selection bias that cannot be removed with
observational data: XPRisk's own decisions censor the outcomes it is evaluated
on. Report how many assessments were excluded for this reason; if the gate was
enforcing, consider a period in which it ran in report-only mode.

### 3.2 What the repository already records

No new instrumentation is needed to build the feature table:

* `deployments`: context (environment, exposure, change status), `commit_id`,
  `branch`, `project`, timestamp, coverage, scanner statuses, data origins, the
  `risk_settings` in force and the score snapshot.
* `risk_factors`: one row per finding with its stable id (`finding_uid`),
  severity weight, category multiplier and raw contribution.
* `findings`: tool, category, severity, rule and location per finding.
* Phase 17 lifecycle tables: whether a finding was NEW or PERSISTENT at that
  deployment, which is a candidate feature (new exposure versus known debt).

The label is the only missing column. Joining incidents by `commit_id` (or by
project, environment and deployment time) yields the study table.

### 3.3 Sample size

Incidents are rare events. As a planning rule, a logistic model needs on the
order of 10 or more positive outcomes per estimated parameter. Severity (4),
category (4) and context (up to 7) parameters therefore call for well over 100
labelled incidents. With fewer, fit a reduced model (for example severity and
one context factor) and say so. Report the number of positives in every result.

## 4. Analysis plan

### 4.1 Split

Split by time, not at random: fit on the earlier period and evaluate on the
later one, so that no deployment is predicted with information from its future.
If several projects are present, also report a leave-one-project-out result.

### 4.2 Fitting weights and multipliers

Model the incident probability with a logistic regression on the
per-assessment counts of findings by severity and category, plus context
indicators. The current model is additive in `weight x multiplier` per finding,
so the comparable fitted form is a regression on those per-finding products
summed per assessment. Report coefficients with 95% intervals (bootstrap over
assessments, or profile likelihood), and compare them with the defaults
rescaled to the same unit. An interval that excludes the default is evidence
against that default (RQ2).

### 4.3 Normalization curve

The anchors map raw risk to 0-100. Refit them as a monotone function of raw risk
against the observed incident rate (isotonic regression), then check whether the
existing anchors fall inside the fitted band.

### 4.4 Thresholds

A threshold is a business decision. Fix the cost ratio of a missed incident to a
blocked safe deployment in advance, choose the SAFE and BLOCK thresholds that
minimize expected cost on the training period, and report on the test period:
precision, recall and false-positive rate at each threshold, ROC-AUC and PR-AUC
(PR-AUC is the more informative under class imbalance), and the Brier score.
Report how sensitive the chosen thresholds are to the cost ratio.

### 4.5 Severity floor (RQ4)

Compare the incident rate of assessments whose only CRITICAL contribution is a
single finding against assessments without CRITICAL findings at a similar raw
score, with a confidence interval for the difference. A floor is supported only
if the interval excludes zero. The floor is a new model component, so if it is
adopted it must be implemented and tested as one, and the comparative study
rerun (`risk-model.md` §7.2).

### 4.6 Baselines

Score every test-period assessment with the four comparative-study policies (S,
C, X, G) using `xprisk_comparative.py`'s policy definitions, and with the fitted
settings. A fitted model that does not outperform G (block on any CRITICAL) does
not justify its complexity.

### 4.7 Applying a result

Fitted constants are applied through the `XPRISK_*` settings, never by editing
code. Every stored assessment records its `risk_settings`, and the Phase 17
analytics never attribute a score change across different settings, so
assessments made before and after a recalibration stay distinguishable. A new
calibration must be followed by `python xprisk_comparative.py` and an update of
the committed comparative report.

## 5. Threats to validity

* **Label noise.** Incidents are under-reported and attribution to a deployment
  is uncertain. State the attribution rule and report results under a strict and
  a lenient rule.
* **Censoring by the gate** (§3.1).
* **Scanner drift.** Trivy's vulnerability database changes daily, so the same
  artifact yields different findings on different days (observed: the
  `clean` scenario image, `python:3.12-slim-bookworm`, produced 283 advisories in
  the recorded fixture and 375 in CI run on 2026-12-04). Record scanner and database versions with each assessment.
* **Missing severity information.** Checkov reports no severities and Gitleaks
  severities are XPRisk-authored (`risk-model.md` §7.3, §7.7), so those weights
  can only be calibrated as category effects.
* **One project.** The repository's own data comes from a demonstration
  application with deliberately insecure targets; it is not a sample of real
  deployments and must not be used as calibration data.

## 6. Limitations that apply now

Until the study above has been run:

1. The model is a **transparent, configurable heuristic**, auditable by
   construction, not a validated risk metric (`risk-model.md` §8).
2. No threshold, weight or curve point has a confidence interval.
3. A single CRITICAL finding can score SAFE (`risk-model.md` §7.2); the severity
   floor that would change this is an open design decision.
4. Large scanner outputs saturate the score at 100, where it no longer ranks
   deployments (`risk-model.md` §7.5).
5. The comparative study is label-free: it shows what each model layer changes,
   not which policy is correct (`risk-model.md` §9.4).
6. The performance figures (`performance.md`) come from one workstation and say
   nothing about accuracy.
