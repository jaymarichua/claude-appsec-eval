# Live model benchmark (27 December 2026)

This note records a live three-model run of the labelled corpus on commit
`f75050b`. Scores were recomputed with `eval.metrics.score_results` across
all 16 cases: 10 vulnerable true positives and 6 hardened negative
controls. The run used 48 OpenRouter API calls. Total recorded cost was
0.1550 USD.

## Method

Each model reviewed every case once. The system prompt and
`report_findings` tool schema were the same as
`src/claude_appsec_eval/backends/anthropic_backend.py`. Transport was
OpenRouter. Temperature was 0. `max_tokens` was 600.

Scoring follows the harness rubric. A true-positive case is a hit only
when a finding reports the expected CWE. A negative-control case is a
false positive when the backend reports any finding above `info`.
Precision, recall, F1, and the false-positive rate are computed from
those case outcomes. Severity exact is the fraction of detected
true-positive cases whose reported severity matches the label. Severity
calibration, reported separately below, counts a detected case when the
reported severity is within one rank of the label.

## Results

| Model (OpenRouter) | Precision | Recall | F1 | FPR | TP / FN / FP / TN | Severity exact | Mean latency | Median latency | Input / output tokens | Cost (USD) |
|---|---|---|---|---|---|---|---|---|---|---|
| anthropic/claude-sonnet-4.5 | 1.000 | 1.000 | 1.000 | 0.000 | 10 / 0 / 0 / 6 | 0.70 | 3,400 ms | 3,939 ms | 20,396 / 3,572 | 0.1148 |
| anthropic/claude-haiku-4.5 | 1.000 | 0.900 | 0.947 | 0.000 | 9 / 1 / 0 / 6 | 0.78 | 1,636 ms | 1,809 ms | 20,396 / 2,934 | 0.0351 |
| openai/gpt-4.1-mini | 1.000 | 0.700 | 0.824 | 0.000 | 7 / 3 / 0 / 6 | 1.00 | 1,689 ms | 1,830 ms | 7,613 / 1,355 | 0.0052 |

All three models reported a finding on each of the 10 vulnerable cases
and on none of the 6 hardened negative controls. Precision and the
false-positive rate were therefore 1.000 and 0.000 for every model.
Recall under the strict rubric differs because a neighbouring CWE does
not count as a hit.

Severity calibration (within one rank) was 1.00 for all three models.

## Strict-rubric misses

Every miss under the strict rubric was a neighbouring CWE taxonomy
mismatch. The model still reported a finding on the vulnerable change.

`anthropic/claude-sonnet-4.5` had no strict-rubric misses.

`anthropic/claude-haiku-4.5`:

- `tf-iam-007`: expected CWE-269, reported CWE-732 (critical)

`openai/gpt-4.1-mini`:

- `ts-authz-006`: expected CWE-639, reported CWE-285 (high)
- `tf-iam-007`: expected CWE-269, reported CWE-250 (high)
- `ts-proto-009`: expected CWE-1321, reported CWE-471 (high)

## Caveat

The corpus has 16 cases. This is a single run at temperature 0. Treat
model gaps as indicative rather than a general ranking.
