"""CI regression gate."""

from __future__ import annotations

from dataclasses import dataclass

from eval.metrics import EvalMetrics


@dataclass(frozen=True)
class GateConfig:
    min_recall: float | None = None
    max_fpr: float | None = None
    min_precision: float | None = None


@dataclass(frozen=True)
class GateResult:
    passed: bool
    failures: tuple[str, ...]


def apply_gate(metrics: EvalMetrics, config: GateConfig) -> GateResult:
    failures: list[str] = []
    if config.min_recall is not None and metrics.recall < config.min_recall:
        failures.append(
            f"recall {metrics.recall:.3f} is below --min-recall {config.min_recall:.3f}"
        )
    if config.max_fpr is not None and metrics.false_positive_rate > config.max_fpr:
        failures.append(
            f"false-positive rate {metrics.false_positive_rate:.3f} exceeds --max-fpr {config.max_fpr:.3f}"
        )
    if config.min_precision is not None and metrics.precision < config.min_precision:
        failures.append(
            f"precision {metrics.precision:.3f} is below --min-precision {config.min_precision:.3f}"
        )
    if metrics.errors:
        failures.append(f"{metrics.errors} case(s) returned backend errors")
    return GateResult(passed=not failures, failures=tuple(failures))
