"""Terminal, JSON, and Markdown evaluation reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from claude_appsec_eval.mapping.controls import map_cwe
from claude_appsec_eval.models import BenchmarkCase, ReviewResult
from eval.gate import GateResult
from eval.metrics import EvalMetrics


def _fmt(value: float) -> str:
    return f"{value:.3f}"


def render_table(metrics: EvalMetrics, gate: GateResult | None = None) -> str:
    rows = [
        ("backend", metrics.backend),
        ("cases", str(metrics.cases)),
        ("precision", _fmt(metrics.precision)),
        ("recall", _fmt(metrics.recall)),
        ("f1", _fmt(metrics.f1)),
        ("false_positive_rate", _fmt(metrics.false_positive_rate)),
        ("cwe_match_rate", _fmt(metrics.cwe_match_rate)),
        ("severity_exact_rate", _fmt(metrics.severity_exact_rate)),
        ("severity_calibration_rate", _fmt(metrics.severity_calibration_rate)),
        ("tp / fn / fp / tn", f"{metrics.true_positives} / {metrics.false_negatives} / {metrics.false_positives} / {metrics.true_negatives}"),
        ("mean_latency_ms", f"{metrics.mean_latency_ms:.2f}"),
        ("total_latency_ms", f"{metrics.total_latency_ms:.2f}"),
        ("input_tokens", str(metrics.total_input_tokens)),
        ("output_tokens", str(metrics.total_output_tokens)),
        (
            "cost_usd",
            "n/a" if metrics.total_cost_usd is None else f"{metrics.total_cost_usd:.6f}",
        ),
        ("errors", str(metrics.errors)),
    ]
    width = max(len(name) for name, _ in rows)
    lines = ["metric".ljust(width) + "  value", "-" * (width + 8)]
    for name, value in rows:
        lines.append(name.ljust(width) + "  " + value)
    lines.append("")
    lines.append("case results")
    lines.append("-" * 72)
    for score in metrics.case_scores:
        if score.kind == "true_positive":
            status = "HIT" if score.detected else "MISS"
        else:
            status = "FP" if score.false_positive else "TN"
        reported = ",".join(score.reported_cwes) or "-"
        lines.append(f"{score.case_id:<28} {score.kind:<18} {status:<4} {reported}")
    if gate is not None:
        lines.append("")
        if gate.passed:
            lines.append("gate: PASS")
        else:
            lines.append("gate: FAIL")
            for failure in gate.failures:
                lines.append(f"  - {failure}")
    return "\n".join(lines) + "\n"


def build_report_payload(
    metrics: EvalMetrics,
    cases: list[BenchmarkCase],
    results: list[ReviewResult],
    gate: GateResult | None = None,
) -> dict[str, Any]:
    findings_with_controls = []
    for result in results:
        for finding in result.findings:
            findings_with_controls.append(
                {
                    "case_id": result.case_id,
                    "finding": finding.to_dict(),
                    "controls": map_cwe(finding.cwe).to_dict(),
                }
            )
    payload: dict[str, Any] = {
        "metrics": metrics.to_dict(),
        "results": [result.to_dict() for result in results],
        "cases": [
            {
                "id": case.id,
                "title": case.title,
                "kind": case.kind,
                "language": case.language,
            }
            for case in cases
        ],
        "control_mappings": findings_with_controls,
    }
    if gate is not None:
        payload["gate"] = {"passed": gate.passed, "failures": list(gate.failures)}
    return payload


def render_markdown(payload: dict[str, Any]) -> str:
    metrics = payload["metrics"]
    lines = [
        f"# Evaluation report ({metrics['backend']})",
        "",
        "Case-level scores on the bundled corpus. Detection of a true-positive",
        "case requires a finding whose CWE matches the expected CWE.",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Precision | {metrics['precision']:.3f} |",
        f"| Recall | {metrics['recall']:.3f} |",
        f"| F1 | {metrics['f1']:.3f} |",
        f"| False-positive rate | {metrics['false_positive_rate']:.3f} |",
        f"| CWE match rate | {metrics['cwe_match_rate']:.3f} |",
        f"| Severity exact rate | {metrics['severity_exact_rate']:.3f} |",
        f"| Severity calibration rate | {metrics['severity_calibration_rate']:.3f} |",
        f"| Mean latency (ms) | {metrics['mean_latency_ms']:.2f} |",
        f"| Input tokens | {metrics['total_input_tokens']} |",
        f"| Output tokens | {metrics['total_output_tokens']} |",
        "",
        "## Cases",
        "",
        "| Case | Kind | Result | Reported CWEs |",
        "| --- | --- | --- | --- |",
    ]
    for score in metrics["case_scores"]:
        if score["kind"] == "true_positive":
            status = "HIT" if score["detected"] else "MISS"
        else:
            status = "FP" if score["false_positive"] else "TN"
        reported = ", ".join(score["reported_cwes"]) or "—"
        lines.append(
            f"| `{score['case_id']}` | {score['kind']} | {status} | {reported} |"
        )
    gate = payload.get("gate")
    if gate:
        lines.extend(["", "## Gate", "", "PASS" if gate["passed"] else "FAIL"])
        for failure in gate["failures"]:
            lines.append(f"- {failure}")
    lines.append("")
    return "\n".join(lines)


def write_reports(payload: dict[str, Any], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(payload), encoding="utf-8")
    return {"json": json_path, "markdown": md_path}
