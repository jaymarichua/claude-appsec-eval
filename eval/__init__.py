"""Evaluation and regression-gate engine."""

from eval.engine import evaluate_corpus
from eval.gate import GateConfig, apply_gate
from eval.metrics import EvalMetrics, score_results

__all__ = [
    "EvalMetrics",
    "GateConfig",
    "apply_gate",
    "evaluate_corpus",
    "score_results",
]
