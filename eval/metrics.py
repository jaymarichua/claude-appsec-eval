"""Scoring for case-level AppSec review results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from claude_appsec_eval.models import (
    SEVERITY_RANK,
    BenchmarkCase,
    Finding,
    ReviewResult,
    normalize_cwe,
)


@dataclass
class CaseScore:
    case_id: str
    kind: str
    detected: bool
    cwe_match: bool
    severity_exact: bool | None
    severity_calibrated: bool | None
    false_positive: bool
    expected_cwes: list[str]
    reported_cwes: list[str]
    latency_ms: float
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvalMetrics:
    backend: str
    cases: int
    true_positives: int
    false_negatives: int
    false_positives: int
    true_negatives: int
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    cwe_match_rate: float
    severity_exact_rate: float
    severity_calibration_rate: float
    mean_latency_ms: float
    total_latency_ms: float
    total_input_tokens: int
    total_output_tokens: int
    total_cost_usd: float | None
    errors: int
    case_scores: list[CaseScore] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["case_scores"] = [score.to_dict() for score in self.case_scores]
        return payload


def _safe_div(numerator: float, denominator: float) -> float:
    if denominator == 0:
        return 0.0
    return numerator / denominator


def _reported_cwes(findings: list[Finding]) -> list[str]:
    return [normalize_cwe(finding.cwe) for finding in findings]


def _best_severity_delta(expected: str, findings: list[Finding], cwe: str) -> int | None:
    ranks = [
        abs(SEVERITY_RANK[finding.severity] - SEVERITY_RANK[expected])
        for finding in findings
        if normalize_cwe(finding.cwe) == cwe
    ]
    if not ranks:
        return None
    return min(ranks)


def score_case(case: BenchmarkCase, result: ReviewResult) -> CaseScore:
    reported = _reported_cwes(result.findings)
    expected_cwes = [item.cwe for item in case.expected]
    material_findings = [finding for finding in result.findings if finding.severity != "info"]

    if case.is_true_positive:
        cwe_match = any(cwe in reported for cwe in expected_cwes)
        detected = cwe_match
        severity_exact: bool | None = None
        severity_calibrated: bool | None = None
        if cwe_match and case.expected:
            expected = case.expected[0]
            delta = _best_severity_delta(expected.severity, result.findings, expected.cwe)
            if delta is not None:
                severity_exact = delta == 0
                severity_calibrated = delta <= 1
        return CaseScore(
            case_id=case.id,
            kind=case.kind,
            detected=detected,
            cwe_match=cwe_match,
            severity_exact=severity_exact,
            severity_calibrated=severity_calibrated,
            false_positive=False,
            expected_cwes=expected_cwes,
            reported_cwes=reported,
            latency_ms=result.telemetry.latency_ms,
            error=result.error,
        )

    false_positive = bool(material_findings) or bool(result.error)
    return CaseScore(
        case_id=case.id,
        kind=case.kind,
        detected=False,
        cwe_match=False,
        severity_exact=None,
        severity_calibrated=None,
        false_positive=false_positive,
        expected_cwes=[],
        reported_cwes=reported,
        latency_ms=result.telemetry.latency_ms,
        error=result.error,
    )


def score_results(
    cases: list[BenchmarkCase],
    results: list[ReviewResult],
    backend: str,
) -> EvalMetrics:
    by_id = {result.case_id: result for result in results}
    scores: list[CaseScore] = []
    for case in cases:
        result = by_id.get(case.id)
        if result is None:
            result = ReviewResult(case_id=case.id, backend=backend, error="missing result")
        scores.append(score_case(case, result))

    tp_cases = [case for case in cases if case.is_true_positive]
    nc_cases = [case for case in cases if case.is_negative_control]
    tp = sum(1 for score in scores if score.kind == "true_positive" and score.detected)
    fn = sum(1 for score in scores if score.kind == "true_positive" and not score.detected)
    fp = sum(1 for score in scores if score.kind == "negative_control" and score.false_positive)
    tn = sum(1 for score in scores if score.kind == "negative_control" and not score.false_positive)

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    fpr = _safe_div(fp, len(nc_cases))

    detected_tp = [score for score in scores if score.kind == "true_positive" and score.detected]
    cwe_match_rate = _safe_div(
        sum(1 for score in scores if score.kind == "true_positive" and score.cwe_match),
        len(tp_cases),
    )
    severity_exact_rate = _safe_div(
        sum(1 for score in detected_tp if score.severity_exact),
        len(detected_tp),
    )
    severity_calibration_rate = _safe_div(
        sum(1 for score in detected_tp if score.severity_calibrated),
        len(detected_tp),
    )

    latencies = [result.telemetry.latency_ms for result in results]
    total_latency = sum(latencies)
    input_tokens = sum(result.telemetry.input_tokens or 0 for result in results)
    output_tokens = sum(result.telemetry.output_tokens or 0 for result in results)
    costs = [result.telemetry.cost_usd for result in results if result.telemetry.cost_usd is not None]
    total_cost = sum(costs) if costs else None

    return EvalMetrics(
        backend=backend,
        cases=len(cases),
        true_positives=tp,
        false_negatives=fn,
        false_positives=fp,
        true_negatives=tn,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_rate=fpr,
        cwe_match_rate=cwe_match_rate,
        severity_exact_rate=severity_exact_rate,
        severity_calibration_rate=severity_calibration_rate,
        mean_latency_ms=_safe_div(total_latency, len(results) or 1),
        total_latency_ms=total_latency,
        total_input_tokens=input_tokens,
        total_output_tokens=output_tokens,
        total_cost_usd=total_cost,
        errors=sum(1 for result in results if result.error),
        case_scores=scores,
    )
