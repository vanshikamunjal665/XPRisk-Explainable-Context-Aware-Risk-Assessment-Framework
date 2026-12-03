# The XPRisk Risk Model

This document specifies the risk-scoring algorithm introduced in Phase 9 and the
explainability layer built on it in Phase 11. It covers what each constant means,
why it has the value it has, and — importantly — what the model cannot do.

> **Status of the constants.** Every number in this document is a **prototype
> design decision made by the authors, not an empirically proven value.** They
> are ordered, internally consistent and defensible as engineering judgement.
> They have **not** been calibrated against incident data, breach datasets, or a
> validated risk standard. No claim of scientific validity is made or implied
> anywhere in XPRisk. Section 7 states the limitations precisely, and Section 8
> describes how the Phase 19 evaluation would test these values properly.

---

## 1. What the model computes

Given a set of normalized findings and a deployment context, XPRisk produces a
score in the range 0–100 and maps it onto one of three deployment decisions.

```
for each finding:
    raw_risk = severity_weight[severity] x category_multiplier[category]

total_raw          = sum(raw_risk for all findings)
base_score         = normalize(total_raw, anchors)          # 0-100, saturating
context_multiplier = product of the three context factors, capped
risk_score         = clamp(base_score x context_multiplier, 0, 100)
decision           = thresholds.decide(risk_score)
```

Two structural properties matter more than the formula.

**Context is applied exactly once, to the normalized base score.** The three
context factors are multiplied together into one multiplier and applied *after*
normalization. They are deliberately not folded into per-finding raw risk. If
they were, context would scale with the *number* of findings, and a large
repository would be penalized for its size rather than for its risk. Applying
context once keeps scores comparable between a two-file project and a
two-thousand-file one.

**The score is a pure function of its inputs.** No randomness, no clock reads, no
dependence on dictionary ordering, and no dependence on the order findings
arrive in. Findings are summed from a sorted sequence because binary
floating-point addition is not associative, so unsorted accumulation would make
scores vary run to run. `tests/test_risk_engine.py` and
`tests/test_scoring.py` assert this directly.

---

## 2. Severity weights

| Severity | Weight | Reasoning |
|----------|-------:|-----------|
| CRITICAL  | 10.0 | RCE, credential compromise, data exposure. |
| HIGH      |  7.0 | Serious, exploitable with some precondition. |
| MEDIUM    |  4.0 | Real but requires conditions or is limited impact. |
| LOW       |  1.0 | Defence in depth, minor misconfiguration. |
| INFO      |  0.0 | Advisory only. Visible, never score-affecting. |

The progression is roughly geometric so that one CRITICAL finding dominates a
handful of LOW findings without erasing them.

`INFO` is weighted zero **deliberately**. An informational notice should be
visible in the findings list without inflating deployment risk; otherwise a
repository with many style advisories would score worse than one with a single
publicly readable storage bucket. INFO findings still appear in the severity
breakdown and finding count, so nothing is hidden.

An unrecognised severity falls back to the MEDIUM weight rather than LOW, so a
scanner reporting a vocabulary XPRisk does not know is treated as mid-risk
rather than silently ignored.

Configured by `XPRISK_WEIGHT_CRITICAL`, `_HIGH`, `_MEDIUM`, `_LOW`, `_INFO`.

---

## 3. Category multipliers

| Category | Multiplier | Reasoning |
|----------|-----------:|-----------|
| SECRET       | 1.30 | Directly exploitable by anyone who obtains the credential. |
| CONTAINER    | 1.20 | Ships with the artifact; reachable wherever it runs. |
| IAC          | 1.10 | Configuration and hygiene risk. |
| SOURCE_CODE  | 1.00 | Baseline. |

A leaked secret is weighted highest because it needs no vulnerability chain: the
credential *is* the finding. A vulnerable dependency requires a reachable
vulnerable code path to matter, which is slightly less direct. IaC and
source-code issues sit just above baseline.

An unknown category is neither amplified nor penalized (multiplier 1.0); it still
contributes its severity weight.

Configured by `XPRISK_CATEGORY_SECRET`, `_CONTAINER`, `_IAC`, `_SOURCE_CODE`.

---

## 4. Context model

Three factors, each with a neutral baseline of 1.0.

### 4.1 Environment

| Environment | Multiplier | Reasoning |
|-------------|-----------:|-----------|
| DEVELOPMENT | 1.00 | Baseline. |
| STAGING     | 1.15 | Partial production resemblance. |
| PRODUCTION  | 1.40 | Closest to real users and real data. |

Development is the baseline at 1.0 so a development scan reads as "the score of
these findings", not as a penalty for where you work.

### 4.2 Exposure

| Exposure | Multiplier | Reasoning |
|----------|-----------:|-----------|
| INTERNAL         | 1.00 | Requires a foothold inside the trust boundary. |
| INTERNET_FACING  | 1.25 | Reachable by unauthenticated attackers. |

This is the single strongest context signal in the model. Internet-facing
removes the need for a prior compromise.

### 4.3 Change status

| Change status | Multiplier | Reasoning |
|---------------|-----------:|-----------|
| EXISTING | 1.00 | Inherited; often not fixable in this change. |
| NEW      | 1.15 | Introduced by this run; still preventable before merge. |

A new finding is this pipeline run's responsibility. A pre-existing one is
inherited. The model does not punish a developer for debt they did not create.

### 4.4 The uplift cap

```
context_multiplier = min(environment x exposure x change_status, 1.6)
```

Production × internet-facing × new multiplies to `1.4 x 1.25 x 1.15 = 2.0125`.
Without a cap, any non-trivial finding set in that context saturates at 100,
which destroys the model's ability to rank two different production deployments
— and ranking is a large part of what a risk score is for. The cap of 1.6 keeps
context influential while leaving headroom above it.

When the cap binds, `was_capped` is set and the explanation reports both the
uncapped product and the applied value, so a reader's arithmetic still
reproduces the score. An explanation never implies an uplift it did not apply.

The cap binds for most production and staging combinations. Section 7.4 treats
this honestly rather than hiding it.

Configured by `XPRISK_ENV_*`, `XPRISK_EXPOSURE_*`, `XPRISK_CHANGE_*`,
`XPRISK_CONTEXT_UPLIFT_CAP`.

---

## 5. The normalization curve

`XPRISK_SCORE_ANCHORS` is a piecewise-linear curve from accumulated raw risk to
a 0–100 base score, written as `raw:score` pairs:

```
0:0, 8:10, 20:30, 45:55, 80:75, 140:90, 220:100
```

Values between anchors interpolate linearly. A raw value above the final anchor
**saturates at 100** rather than extrapolating: a score above 100 is meaningless,
and an extrapolated one would rank repositories by size.

The curve is **sub-linear by design**. The first 8 raw units buy 10 points; the
last 80 units buy only 10. This encodes diminishing returns explicitly and is
what stops a large repository from being permanently pinned at BLOCK.

Validation rejects any curve that does not start at `0:0` (so no finding can
score zero risk), does not end at score 100 (so the scale really is 0–100), or
whose raw/score values are not strictly increasing.

---

## 6. Decision bands

| Decision | Score range | Meaning |
|----------|-------------|---------|
| SAFE     | `0 <= s < 30`   | The pipeline may proceed. |
| WARNING  | `30 <= s < 70`  | Proceed, but a human should look. |
| BLOCK    | `70 <= s <= 100`| The pipeline must not proceed. |

Bands are half-open `[lower, upper)`, except BLOCK which is closed at the top, so
every score maps to **exactly one** decision — no overlap, no gap.

Three bands rather than two because a two-band model must answer "is this bad?"
with a yes/no, forcing the threshold to sit wherever the author felt about risk
appetite. WARNING expresses the genuinely common case: findings that are real and
worth fixing but do not justify stopping a deployment.

Configured by `XPRISK_THRESHOLD_SAFE` and `XPRISK_THRESHOLD_WARNING`.

---

## 7. Limitations

These are real constraints of the current design, stated plainly.

### 7.1 The constants are not empirically calibrated

Section 8 is the honest version of this. Nothing here has been validated against
incident data.

### 7.2 A single CRITICAL finding does not reach BLOCK

This is the model's most significant weakness and it is worth being explicit
about. Measured with the shipped defaults in `production/internet-facing`:

| Findings | Score | Decision |
|----------|------:|----------|
| 1 CRITICAL secret | 29.3 | SAFE |
| 2 CRITICAL secrets | 57.6 | WARNING |
| 3 CRITICAL secrets | 78.4 | BLOCK |

A **single leaked credential scored SAFE.** For a security tool that is
indefensible as a final answer, and it is not a tuning detail — it is a
structural property of additive scoring.

The cause is arithmetic. One CRITICAL secret contributes `10.0 x 1.3 = 13.0`
raw units. Five MEDIUM IaC findings contribute `5 x 4.0 x 1.1 = 22.0` raw units.
A purely additive model therefore always values *n* medium findings above *one*
critical finding, no matter how the curve is shaped.

Why it was not simply "fixed":

- **Steepening the curve does not work.** To make one CRITICAL reach BLOCK the
  base score at raw 13 must exceed 70, which requires an absurd first segment and
  destroys discrimination across the entire range.
- **A severity floor changes the model.** The conventional repair is a rule such
  as "if any CRITICAL is present the decision is at least WARNING". That is a
  defensible design, but it is an **additional model component**, not a
  recalibration, and it would need its own justification and testing.

This is flagged as an **open design decision** for Phase 19 evaluation, not
silently patched. `docs/risk-model.md` documents the measured numbers so the
trade-off is visible to an examiner rather than buried.

### 7.3 Checkov contributes no severity information

Verified empirically against Checkov 3.3.22: **every Terraform resource check
reports `severity: null`.** The normalizer's
`CHECKOV_MISSING_SEVERITY_POLICY` maps these to MEDIUM.

Consequence: for IaC findings, severity is uninformative and **count is the only
discriminating signal**. The verified runs give 24 findings for
`infrastructure/scenarios/insecure` versus 8 for `infrastructure/scenarios/clean`, and that
3:1 ratio is what separates the two scenarios — not the severity labels.

XPRisk deliberately does **not** invent severities for Checkov checks. Assigning
one would be XPRisk-authored editorial judgement that would need labelling as
such, and it would manufacture a precision the scanner does not provide.

### 7.4 The context cap binds often

The cap binds for production × internet-facing × new and most production
combinations. Beyond that point, context differences stop affecting the score.
The model handles this by reporting `was_capped`, but a deployment that saturates
the cap cannot be ranked against another that also saturates it.

### 7.5 Saturation hides differences

Both the curve and the final clamp saturate. Large real scanner outputs (the
verified Trivy runs produced 651 and 283 findings) score 100.0 in every context
and under every policy. For those inputs the score carries **no** discriminating
information, which is visible in `reports/comparative_study_results.json`.

### 7.6 One finding type, one severity

Findings are flattened to severity and category before scoring. Two findings with
identical severity and category contribute identically regardless of exploit
path, affected asset count, or data sensitivity. `risk_engine` does not
currently use scanner-supplied CVSS vectors or exploit-prediction scores.

### 7.7 Gitleaks severity is XPRisk-defined

Verified against Gitleaks 8.30.1: the tool reports no severity of its own. XPRisk
assigns it via `GITLEAKS_RULE_SEVERITY` in `normalizer/normalizer.py`, a
rule-based mapping from rule name to severity. These are **XPRisk-authored
severities**, and `fixtures/gitleaks/` documents the policy.

### 7.8 SonarQube is unverified

The SonarQube adapter has never been run against a live instance. Its severity
handling is unverified and may need its own policy, as Checkov did.

---

## 8. How Phase 19 would validate this properly

The constants are hypotheses. Testing them requires data XPRisk does not have:

1. **Collect labelled deployment outcomes.** For a sample of real changes,
   record whether a deployment incident followed, and within what window.
2. **Fit the weights rather than asserting them.** Regress observed incident
   frequency on severity and category to derive weights instead of choosing them.
3. **Tune thresholds to a stated risk appetite**, and report the resulting
   precision/recall and false-positive rate. A threshold is a business
   decision, and the numbers should be presented as such.
4. **Test the severity-floor question (7.2) empirically.** Measure how often a
   lone CRITICAL precedes an incident. If it is frequent, that is evidence for a
   floor; if rare, the additive model stands.
5. **Report confidence intervals.** No number in this document has one yet.

Until then the model should be described as a **transparent, configurable
heuristic that is auditable by construction**, which is a genuine and defensible
engineering contribution, and not as a validated risk metric.

---

## 9. Comparative study (methodology Step 4)

Because every constant is injectable, the same findings can be scored under
different policies without editing code. `xprisk_comparative.py` does this and
writes `reports/comparative_study_results.json` (report version 2).

> **Correction (Sprint 2, A6).** The first version of this study defined policies
> C and X as the same object, `RiskEngine(DEFAULT_RISK_SETTINGS)`, and left the
> context multipliers switched on for S. All three policies therefore applied
> deployment context. All 32 C-vs-X rows were identical, and the study could not
> isolate what context contributes. The previous text of this section claimed C
> was context-neutral and scored "36.4 in both" contexts, which the committed
> results contradicted. The harness, the results file and this section have been
> rebuilt. `tests/test_comparative_study.py` now fails if they disagree again.

### 9.1 Policies

S, C and X run through the unchanged production `RiskEngine`, with the production
curve and thresholds (SAFE < 30 ≤ WARNING < 70 ≤ BLOCK). They differ only in the
injected `RiskSettings`, so each step isolates one model layer:

| ID | Policy | Severity | Category | Context | Output |
|----|--------|----------|----------|---------|--------|
| **S** | Severity-only score | production weights | 1.0 | 1.0 | score + band |
| **C** | Severity × category, context-neutral | production weights | production | 1.0 | score + band |
| **X** | XPRisk context-aware (production default) | production weights | production | production | score + band |
| **G** | Severity gate | any CRITICAL? | – | – | BLOCK / SAFE |

* S → C isolates the **category** multipliers.
* C → X isolates the **deployment-context** multipliers and the uplift cap. In
  the neutral context (`development/internal/existing`, every multiplier 1.0),
  X equals C exactly.
* G is the conventional industry gate (e.g. `trivy --exit-code 1 --severity
  CRITICAL`). It has no score.

**A maximum-CVSS baseline is not run.** The committed Trivy fixtures carry no
CVSS data (`tools/regenerate_trivy_fixtures.py` omits the field), and the
finding sets are severity counts, so any CVSS value would be invented. The report
records this under `unavailable_baselines`.

The four contexts are `development/internal` (existing), `staging/internal`
(existing), `production/internal` (existing) and `production/internet-facing`
(new). The nine finding sets reproduce verified scanner runs (§7.3, §7.5) or the
threshold-relevant cases, including the six-finding set used by integration
TEST 4 and TEST 5.

### 9.2 Scenario-wise results

Score and decision per policy. `n/a` = G produces no score.

| Finding set | Context | S | C | X | G |
|---|---|---|---|---|---|
| 2 real secret findings | development/internal | 25.0 SAFE | 32.1 WARNING | 32.1 WARNING | n/a BLOCK |
| 2 real secret findings | staging/internal | 25.0 SAFE | 32.1 WARNING | 36.9 WARNING | n/a BLOCK |
| 2 real secret findings | production/internal | 25.0 SAFE | 32.1 WARNING | 44.9 WARNING | n/a BLOCK |
| 2 real secret findings | production/internet-facing | 25.0 SAFE | 32.1 WARNING | 51.4 WARNING | n/a BLOCK |
| 1 CRITICAL secret | development/internal | 13.3 SAFE | 18.3 SAFE | 18.3 SAFE | n/a BLOCK |
| 1 CRITICAL secret | staging/internal | 13.3 SAFE | 18.3 SAFE | 21.1 SAFE | n/a BLOCK |
| 1 CRITICAL secret | production/internal | 13.3 SAFE | 18.3 SAFE | 25.7 SAFE | n/a BLOCK |
| 1 CRITICAL secret | production/internet-facing | 13.3 SAFE | 18.3 SAFE | 29.3 SAFE | n/a BLOCK |
| 5 MEDIUM iac | development/internal | 30.0 WARNING | 32.0 WARNING | 32.0 WARNING | n/a SAFE |
| 5 MEDIUM iac | staging/internal | 30.0 WARNING | 32.0 WARNING | 36.8 WARNING | n/a SAFE |
| 5 MEDIUM iac | production/internal | 30.0 WARNING | 32.0 WARNING | 44.8 WARNING | n/a SAFE |
| 5 MEDIUM iac | production/internet-facing | 30.0 WARNING | 32.0 WARNING | 51.2 WARNING | n/a SAFE |
| 6 MEDIUM iac | development/internal | 34.0 WARNING | 36.4 WARNING | 36.4 WARNING | n/a SAFE |
| 6 MEDIUM iac | staging/internal | 34.0 WARNING | 36.4 WARNING | 41.9 WARNING | n/a SAFE |
| 6 MEDIUM iac | production/internal | 34.0 WARNING | 36.4 WARNING | 51.0 WARNING | n/a SAFE |
| 6 MEDIUM iac | production/internet-facing | 34.0 WARNING | 36.4 WARNING | 58.2 WARNING | n/a SAFE |
| 8 MEDIUM iac (clean) | development/internal | 42.0 WARNING | 45.2 WARNING | 45.2 WARNING | n/a SAFE |
| 8 MEDIUM iac (clean) | staging/internal | 42.0 WARNING | 45.2 WARNING | 52.0 WARNING | n/a SAFE |
| 8 MEDIUM iac (clean) | production/internal | 42.0 WARNING | 45.2 WARNING | 63.3 WARNING | n/a SAFE |
| 8 MEDIUM iac (clean) | production/internet-facing | 42.0 WARNING | 45.2 WARNING | 72.3 BLOCK | n/a SAFE |
| 24 MEDIUM iac (insecure) | development/internal | 79.0 BLOCK | 81.4 BLOCK | 81.4 BLOCK | n/a SAFE |
| 24 MEDIUM iac (insecure) | staging/internal | 79.0 BLOCK | 81.4 BLOCK | 93.6 BLOCK | n/a SAFE |
| 24 MEDIUM iac (insecure) | production/internal | 79.0 BLOCK | 81.4 BLOCK | 100.0 BLOCK | n/a SAFE |
| 24 MEDIUM iac (insecure) | production/internet-facing | 79.0 BLOCK | 81.4 BLOCK | 100.0 BLOCK | n/a SAFE |
| 651 CRIT/HIGH/MED/LOW container | development/internal | 100.0 BLOCK | 100.0 BLOCK | 100.0 BLOCK | n/a BLOCK |
| 651 CRIT/HIGH/MED/LOW container | staging/internal | 100.0 BLOCK | 100.0 BLOCK | 100.0 BLOCK | n/a BLOCK |
| 651 CRIT/HIGH/MED/LOW container | production/internal | 100.0 BLOCK | 100.0 BLOCK | 100.0 BLOCK | n/a BLOCK |
| 651 CRIT/HIGH/MED/LOW container | production/internet-facing | 100.0 BLOCK | 100.0 BLOCK | 100.0 BLOCK | n/a BLOCK |
| 283 CRIT/HIGH/MED/LOW container | development/internal | 100.0 BLOCK | 100.0 BLOCK | 100.0 BLOCK | n/a BLOCK |
| 283 CRIT/HIGH/MED/LOW container | staging/internal | 100.0 BLOCK | 100.0 BLOCK | 100.0 BLOCK | n/a BLOCK |
| 283 CRIT/HIGH/MED/LOW container | production/internal | 100.0 BLOCK | 100.0 BLOCK | 100.0 BLOCK | n/a BLOCK |
| 283 CRIT/HIGH/MED/LOW container | production/internet-facing | 100.0 BLOCK | 100.0 BLOCK | 100.0 BLOCK | n/a BLOCK |
| 1 CRIT secret + 24 MEDIUM iac | development/internal | 81.5 BLOCK | 84.7 BLOCK | 84.7 BLOCK | n/a BLOCK |
| 1 CRIT secret + 24 MEDIUM iac | staging/internal | 81.5 BLOCK | 84.7 BLOCK | 97.3 BLOCK | n/a BLOCK |
| 1 CRIT secret + 24 MEDIUM iac | production/internal | 81.5 BLOCK | 84.7 BLOCK | 100.0 BLOCK | n/a BLOCK |
| 1 CRIT secret + 24 MEDIUM iac | production/internet-facing | 81.5 BLOCK | 84.7 BLOCK | 100.0 BLOCK | n/a BLOCK |

### 9.3 Label-free metrics

There are no ground-truth labels, so nothing below measures which policy is
*correct*. These are observable properties of each policy.

| Policy | Sets whose score varies with context | Sets whose decision varies with context | Saturated rows (score 100) | CRITICAL-present-but-SAFE rows |
|---|---:|---:|---:|---:|
| S | 0/9 | 0/9 | 8/36 | 8/36 |
| C | 0/9 | 0/9 | 8/36 | 4/36 |
| X | 7/9 | 1/9 | 12/36 | 4/36 |
| G | 0/9 | 0/9 | n/a | 0/36 |

Pairwise decision agreement over the 36 finding-set × context cells:

| Pair | Agree | Total |
|---|---:|---:|
| S-C | 32 | 36 |
| S-X | 31 | 36 |
| S-G | 12 | 36 |
| C-X | 35 | 36 |
| C-G | 12 | 36 |
| X-G | 12 | 36 |

Insecure vs hardened Checkov IaC (24 vs 8 MEDIUM findings):

| Policy | Context | Insecure | Hardened | Ratio | Decisions differ? |
|---|---|---:|---:|---:|---|
| S | every context | 79.0 BLOCK | 42.0 WARNING | 1.88x | yes |
| C | every context | 81.4 BLOCK | 45.2 WARNING | 1.80x | yes |
| X | development/internal | 81.4 BLOCK | 45.2 WARNING | 1.80x | yes |
| X | staging/internal | 93.6 BLOCK | 52.0 WARNING | 1.80x | yes |
| X | production/internal | 100.0 BLOCK | 63.3 WARNING | 1.58x | yes |
| X | production/internet-facing | 100.0 BLOCK | 72.3 BLOCK | 1.38x | **no** |
| G | every context | SAFE | SAFE | n/a | no |

For the Trivy container pair (651 vs 283 findings), **no policy separates the
two**: S, C and X score 100.0 BLOCK for both in every context, and G blocks both
because the hardened image still carries 5 CRITICAL advisories.

### 9.4 What the comparison shows

1. **The study now isolates context.** S, C and G give the same score and
   decision for a finding set in every context (0/9 sets vary). X varies in 7 of
   9 sets. The two that do not vary are the container sets, which saturate at
   100 under every policy (§7.5).
2. **Context changes scores far more than decisions.** X differs from C in 21
   of 36 scores but in **1 of 36 decisions**. With these thresholds, context
   mostly moves a score within its band.
3. **The one decision context changes reduces discrimination.** That decision
   is the hardened IaC set (8 MEDIUM findings) in production/internet-facing,
   which X moves from WARNING to BLOCK. In that context X blocks the hardened
   and the insecure IaC sets alike, while S and C separate them (BLOCK vs
   WARNING) in every context. The insecure set saturates at 100, which also
   lowers the score ratio from 1.80x to 1.38x.
4. **Context increases saturation.** X has 12 saturated rows against 8 for C,
   so in production it ranks fewer finding sets apart.
5. **Category multipliers matter more to decisions than context here.** S → C
   changes 4 decisions (the two real secrets move from SAFE to WARNING in every
   context); C → X changes 1.
6. **The severity gate catches what the scores miss, and misses what they
   catch.** G is the only policy that blocks the single CRITICAL secret. S, C
   and X all call it SAFE in every context (§7.2), and S also calls the two real
   secrets SAFE. But G ignores volume: it passes 24 MEDIUM IaC findings as SAFE,
   and it agrees with every score policy in only 12 of 36 cells.

**Conclusion.** These results **do not show that the context-aware model makes
better decisions** than the context-neutral baseline C. They show that context
is an effective, auditable lever on the *score*: identical findings score
higher in production and when internet-facing (for example 36.4 → 58.2 for the
six-finding set, where C stays at 36.4). Under the current thresholds, though,
it changed only one decision across these scenarios, and that change removed the
separation between the insecure and hardened IaC configurations. Whether a
stricter production gate is *desirable* is a risk-appetite question that only
labelled outcome data can answer (§8). The single-CRITICAL miss shared by S, C
and X, which G avoids, is the strongest evidence here for the severity-floor
question in §7.2. That question is still open and is not implemented in the
production engine.

### 9.5 Reproducing and guarding the results

```powershell
.\.venv\Scripts\python.exe xprisk_comparative.py          # print and rewrite the report
.\.venv\Scripts\python.exe xprisk_comparative.py --check  # exit 1 if the committed report is stale
```

The harness is deterministic and writes LF-terminated JSON, so a re-run leaves
the tracked file byte-identical. `tests/test_comparative_study.py` asserts that
C and S are context-invariant, that X responds to context and equals C in the
neutral context, that G blocks exactly the sets containing a CRITICAL finding,
that the policies are distinct, that the committed report matches a fresh run,
and that every number in the tables above matches the report.

---

## 10. Explainability (Phase 11)

Every number XPRisk publishes is reconstructible by hand from the explanation
payload. For 24 MEDIUM IaC findings plus 1 CRITICAL secret in production:

```
per_finding_risk   sum over findings of (severity_weight x category_multiplier)  = 118.6000
normalise          interpolate(118.6000, anchors) -> base score                    =  84.6500
context_uplift     1.4 x 1.25 x 1.15 = 2.0125, capped to 1.6000                  =   1.6000
final_score        clamp(84.6500 x 1.6000 = 135.4400, 0, 100)                     = 100.0000
decision           score 100.0000 against thresholds safe=30 warning=70           =   BLOCK
```

`tests/test_explainability.py::test_explanation_score_is_reproducible_from_the_payload_alone`
re-derives the score using **only** fields published in the explanation and
asserts equality against the engine's result. This makes "verifiable by hand" an
enforced property rather than a claim in a docstring.

Three further rules:

- **A finding that contributed nothing cannot be named as a reason.** Zero-risk
  findings remain in the severity breakdown but are excluded from contributors.
- **A context factor that was not applicable cannot be blamed.** All three
  factors are always reported, including non-amplifying ones, so a reader can
  distinguish "did not raise this" from "was never considered".
- **Remediation is a simulation, not a heuristic.** Resolving findings
  re-runs the engine's own normalization over the reduced set, so projected
  scores are what the system would actually produce. They are labelled
  predictions, never guarantees.

`context_alternatives()` reports what the score would be under every other
context. This is informational only: XPRisk does **not** recommend reducing
exposure or targeting a less critical environment to pass a gate. Finding-based
remediation is listed first for that reason.

---

## 11. Configuration and layering

`risk_engine` reads **nothing** from the environment. Phases 6 and 8 established
that domain packages stay free of ambient configuration; Phase 9 preserves it.

- `risk_engine/settings.py` holds the defaults. Override by constructing
  `RiskSettings` with different values.
- `backend/app/config.py` reads the `XPRISK_*` variables via pydantic-settings,
  validates them at startup, and constructs the `RiskSettings` injected into
  `RiskEngine`.

`.env.example` is the contract. `tests/test_config.py` asserts that every
`XPRISK_*` risk variable declared there is a real field, that the shipped
defaults match the documented values, and — via AST inspection rather than
substring matching — that no module in `risk_engine` or `normalizer` reads
`os.environ` or imports `pydantic_settings`.

Malformed configuration fails at startup rather than producing a quietly wrong
score. These all raise immediately:

```
XPRISK_SCORE_ANCHORS=0:0,8:10,4:20    raw values must increase
XPRISK_SCORE_ANCHORS=0:0,8:10,220:90   must end at score 100
XPRISK_SCORE_ANCHORS=0:0               needs at least two points
XPRISK_THRESHOLD_SAFE=90               thresholds must satisfy 0 <= safe < warning
XPRISK_CONTEXT_UPLIFT_CAP=0.5          cap must be >= 1.0
```

---

## 12. Reproducing the numbers

```powershell
# full test suite
.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q

# the six integration scenarios, with actual outcomes
.\.venv\Scripts\python.exe run_integration_scenarios.py

# the comparative study, writes reports/comparative_study_results.json
.\.venv\Scripts\python.exe xprisk_comparative.py
```

`run_integration_scenarios.py` reports what the model **does**, including where
the result contradicts the scenario name, rather than asserting what it should
do. The 7.2 finding above comes from that script.