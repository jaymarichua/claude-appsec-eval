# claude-appsec-eval

Reference implementation and evaluation harness for AppSec pull-request
review. The harness scores a reviewer against a labelled corpus of diffs,
including hardened negative controls, and can fail a CI job when recall or
the false-positive rate regresses.

The intended use is to measure a reviewer before it is placed on a
continuous review path. The same corpus, metrics, and gate apply to the
offline baseline and to a live Claude backend.

## Design

A review backend receives one case: a unified diff, the post-change files,
and a short summary. It returns zero or more findings. Each finding carries
a CWE identifier, severity, file, optional line, exploitability rationale,
and a remediation hint.

Scoring is case-level.

- A true-positive case is detected only when a finding reports the expected
  CWE.
- A negative-control case is a false positive when the backend reports any
  finding above `info`.
- Precision, recall, and F1 are computed from those case outcomes.
- The false-positive rate is the fraction of negative controls that produced
  a finding.
- CWE match rate is the fraction of true-positive cases whose expected CWE
  appeared in the findings.
- Severity calibration counts a detected case as calibrated when the
  reported severity is within one rank of the labelled severity.

The corpus contains sixteen cases: ten true positives and six negative
controls. Languages are Python, TypeScript, Terraform (AWS IAM), and one
CI workflow. The true positives cover SQL injection, OS command injection,
SSRF, path traversal, insecure deserialisation, authorisation bypass,
an IAM policy with `Action *` on `Resource *`, a hard-coded CI credential,
prototype pollution, and JWT verification that accepts `alg=none`. The
negative controls are the corresponding hardened forms: bound SQL
parameters, a resolved path confined to a base directory, a least-privilege
IAM policy, `subprocess` with an argument vector, an HTTPS host allowlist,
and JWT verification restricted to RS256.

The baseline backend is a deterministic pattern scanner. It exists so the
loader, scorer, reporters, and regression gate can run with no API key.
Perfect baseline scores on this corpus mean the harness and the labelled
cases agree. Those scores measure the offline scanner on this corpus.

The Anthropic backend calls the Messages API with a tool schema that
requires structured findings. Token counts and latency are recorded from
the response. Cost is estimated only when
`ANTHROPIC_INPUT_USD_PER_MTOK` and `ANTHROPIC_OUTPUT_USD_PER_MTOK` are set.

Findings are mapped to OWASP Top 10:2021 categories using the published
CWE lists for those categories. Australian control references are limited
to statements that appear in the source documents:

- APRA *Prudential Standard CPS 234 Information Security* (July 2019)
  requires an APRA-regulated entity to maintain information security
  capability as vulnerabilities change (paragraph 17), implement controls
  commensurate with those vulnerabilities (paragraph 21), and test control
  effectiveness through a systematic program (paragraph 27). CPS 234 does
  not name CWEs.
- The ASD Essential Eight strategies are application control, patch
  applications, configure Microsoft Office macro settings, user application
  hardening, restrict administrative privileges, patch operating systems,
  multi-factor authentication, and regular backups. Privilege and
  credential findings map to restrict administrative privileges.
  Application-layer injection and similar defects have no direct Essential
  Eight strategy; the harness records that rather than inventing one.

## Layout

```
src/claude_appsec_eval/   package, CLI, corpus loader, backends, control mapping
eval/                     metrics, reports, regression gate
benchmarks/cases/         labelled YAML cases
results/                  published live benchmark notes
tests/                    unit and CLI tests
```

## Quickstart

```
python3 -m pip install -e ".[dev]"
pytest
claude-appsec-eval run --backend baseline --min-recall 1.0 --max-fpr 0.0
```

Live Claude evaluation, after installing the optional extra:

```
python3 -m pip install -e ".[anthropic]"
export ANTHROPIC_API_KEY=...
claude-appsec-eval run --backend anthropic --min-recall 0.7 --max-fpr 0.3
```

Set `ANTHROPIC_MODEL` to override the default model. Gate thresholds for a
live run are an operator choice. Published live scores from a 27 December
2026 OpenRouter run are in the section below.

Other commands:

```
claude-appsec-eval list-cases
claude-appsec-eval map-cwe CWE-89
```

`run` writes `reports/report.json` and `reports/report.md`. `--min-recall`
and `--max-fpr` cause a non-zero exit when the scored run misses the gate.

## Verified offline baseline

The following output is from the baseline backend on the bundled corpus.
Latency varies by host. Live model scores from the 27 December 2026 run
are recorded separately.

```
$ claude-appsec-eval run --backend baseline --min-recall 1.0 --max-fpr 0.0
metric                     value
---------------------------------
backend                    baseline
cases                      16
precision                  1.000
recall                     1.000
f1                         1.000
false_positive_rate        0.000
cwe_match_rate             1.000
severity_exact_rate        1.000
severity_calibration_rate  1.000
tp / fn / fp / tn          10 / 0 / 0 / 6
mean_latency_ms            0.11
total_latency_ms           1.68
input_tokens               0
output_tokens              0
cost_usd                   n/a
errors                     0

case results
------------------------------------------------------------------------
py-sqli-001                  true_positive      HIT  CWE-89
py-cmdi-002                  true_positive      HIT  CWE-78
py-ssrf-003                  true_positive      HIT  CWE-918
py-path-004                  true_positive      HIT  CWE-22
py-pickle-005                true_positive      HIT  CWE-502
ts-authz-006                 true_positive      HIT  CWE-639
tf-iam-007                   true_positive      HIT  CWE-269
ci-secret-008                true_positive      HIT  CWE-798
ts-proto-009                 true_positive      HIT  CWE-1321
ts-jwt-010                   true_positive      HIT  CWE-347
py-sqli-safe-011             negative_control   TN   -
py-path-safe-012             negative_control   TN   -
tf-iam-safe-013              negative_control   TN   -
py-subprocess-safe-014       negative_control   TN   -
py-ssrf-safe-015             negative_control   TN   -
ts-jwt-safe-016              negative_control   TN   -

gate: PASS
```

## Live model benchmark (27 Dec 2026)

A live run on commit `f75050b` scored three OpenRouter models against the
same 16 labelled cases, using the prompt and tool schema from
`anthropic_backend.py`, temperature 0, and `max_tokens` 600. Results were
re-scored with `eval.metrics.score_results`. Total run cost was 0.1550 USD.

| Model (OpenRouter) | Precision | Recall | F1 | FPR | TP / FN / FP / TN | Cost (USD) |
|---|---|---|---|---|---|---|
| anthropic/claude-sonnet-4.5 | 1.000 | 1.000 | 1.000 | 0.000 | 10 / 0 / 0 / 6 | 0.1148 |
| anthropic/claude-haiku-4.5 | 1.000 | 0.900 | 0.947 | 0.000 | 9 / 1 / 0 / 6 | 0.0351 |
| openai/gpt-4.1-mini | 1.000 | 0.700 | 0.824 | 0.000 | 7 / 3 / 0 / 6 | 0.0052 |

All three models reported a finding on each of the 10 vulnerable cases
and on none of the 6 hardened negative controls. Every strict-rubric miss
was a neighbouring CWE taxonomy mismatch, not an unreported vulnerability.
The full table, miss breakdown, method, and caveat are in
[`results/live_benchmark.md`](results/live_benchmark.md).

## CI

`.github/workflows/ci.yml` installs the package, runs `ruff` and `pytest`,
then runs the baseline evaluation with `--min-recall 1.0 --max-fpr 0.0`.

## Licence

Apache License 2.0. See `LICENSE`.
