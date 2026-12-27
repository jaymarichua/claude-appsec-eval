"""Run a reviewer backend across the corpus and score the results."""

from __future__ import annotations

from pathlib import Path

from claude_appsec_eval.backends import get_reviewer
from claude_appsec_eval.corpus import load_corpus
from claude_appsec_eval.models import BenchmarkCase, ReviewResult
from eval.gate import GateConfig, GateResult, apply_gate
from eval.metrics import EvalMetrics, score_results
from eval.report import build_report_payload, render_table, write_reports


def review_cases(cases: list[BenchmarkCase], backend: str) -> list[ReviewResult]:
    reviewer = get_reviewer(backend)
    return [reviewer.review(case) for case in cases]


def evaluate_corpus(
    *,
    backend: str,
    corpus_dir: Path | None = None,
    out_dir: Path | None = None,
    gate_config: GateConfig | None = None,
) -> tuple[EvalMetrics, GateResult | None, str]:
    cases = load_corpus(corpus_dir)
    results = review_cases(cases, backend)
    metrics = score_results(cases, results, backend)
    gate = apply_gate(metrics, gate_config) if gate_config is not None else None
    table = render_table(metrics, gate)
    if out_dir is not None:
        payload = build_report_payload(metrics, cases, results, gate)
        write_reports(payload, out_dir)
    return metrics, gate, table
