from pathlib import Path

from eval.gate import GateConfig, apply_gate
from eval.metrics import score_results

from claude_appsec_eval.backends.baseline import BaselineReviewer
from claude_appsec_eval.corpus import load_corpus
from claude_appsec_eval.models import Finding, ReviewResult, ReviewTelemetry

CORPUS = Path(__file__).resolve().parents[1] / "benchmarks" / "cases"


def test_perfect_baseline_metrics() -> None:
    cases = load_corpus(CORPUS)
    reviewer = BaselineReviewer()
    results = [reviewer.review(case) for case in cases]
    metrics = score_results(cases, results, "baseline")
    assert metrics.recall == 1.0
    assert metrics.precision == 1.0
    assert metrics.false_positive_rate == 0.0
    assert metrics.f1 == 1.0
    assert metrics.cwe_match_rate == 1.0
    gate = apply_gate(metrics, GateConfig(min_recall=1.0, max_fpr=0.0))
    assert gate.passed


def test_false_positive_on_negative_control_fails_gate() -> None:
    cases = load_corpus(CORPUS)
    results = []
    for case in cases:
        findings = []
        if case.id == "py-sqli-safe-011":
            findings = [
                Finding(
                    cwe="CWE-89",
                    severity="high",
                    file="app/accounts.py",
                    line=6,
                    title="spurious",
                    exploitability="none",
                    remediation="none",
                )
            ]
        elif case.is_true_positive:
            expected = case.expected[0]
            findings = [
                Finding(
                    cwe=expected.cwe,
                    severity=expected.severity,
                    file=expected.file,
                    line=expected.line,
                    title=expected.title,
                    exploitability="test",
                    remediation="test",
                )
            ]
        results.append(
            ReviewResult(
                case_id=case.id,
                backend="fixture",
                findings=findings,
                telemetry=ReviewTelemetry(latency_ms=1.0),
            )
        )
    metrics = score_results(cases, results, "fixture")
    assert metrics.false_positives == 1
    assert metrics.false_positive_rate == 1 / 6
    gate = apply_gate(metrics, GateConfig(min_recall=1.0, max_fpr=0.0))
    assert not gate.passed
