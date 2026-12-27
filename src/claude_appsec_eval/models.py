"""Shared data models for cases, findings, and review telemetry."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["critical", "high", "medium", "low", "info"]
CaseKind = Literal["true_positive", "negative_control"]

SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

VALID_SEVERITIES = frozenset(SEVERITY_RANK)


def normalize_cwe(value: str | int) -> str:
    text = str(value).strip().upper()
    number = text[4:] if text.startswith("CWE-") else text
    if not number.isdigit():
        raise ValueError(f"invalid CWE identifier: {value!r}")
    return f"CWE-{int(number)}"


def normalize_severity(value: str) -> Severity:
    text = value.strip().lower()
    if text not in VALID_SEVERITIES:
        raise ValueError(f"invalid severity: {value!r}")
    return text  # type: ignore[return-value]


@dataclass(frozen=True)
class ExpectedFinding:
    cwe: str
    severity: Severity
    file: str
    line: int | None = None
    title: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExpectedFinding:
        line = data.get("line")
        return cls(
            cwe=normalize_cwe(data["cwe"]),
            severity=normalize_severity(str(data["severity"])),
            file=str(data["file"]),
            line=int(line) if line is not None else None,
            title=str(data.get("title", "")),
        )


@dataclass(frozen=True)
class BenchmarkCase:
    id: str
    title: str
    language: str
    kind: CaseKind
    summary: str
    diff: str
    files: dict[str, str]
    expected: tuple[ExpectedFinding, ...]
    tempting_cwe: str | None = None

    @property
    def is_true_positive(self) -> bool:
        return self.kind == "true_positive"

    @property
    def is_negative_control(self) -> bool:
        return self.kind == "negative_control"


@dataclass
class Finding:
    cwe: str
    severity: Severity
    file: str
    line: int | None
    title: str
    exploitability: str
    remediation: str
    confidence: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        line = data.get("line")
        confidence = data.get("confidence", 1.0)
        return cls(
            cwe=normalize_cwe(data["cwe"]),
            severity=normalize_severity(str(data.get("severity", "medium"))),
            file=str(data.get("file", "")),
            line=int(line) if line is not None else None,
            title=str(data.get("title", "")),
            exploitability=str(data.get("exploitability", data.get("exploitability_rationale", ""))),
            remediation=str(data.get("remediation", data.get("remediation_patch_hint", ""))),
            confidence=float(confidence),
        )


@dataclass
class ReviewTelemetry:
    latency_ms: float
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    model: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ReviewResult:
    case_id: str
    backend: str
    findings: list[Finding] = field(default_factory=list)
    telemetry: ReviewTelemetry = field(default_factory=lambda: ReviewTelemetry(latency_ms=0.0))
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "backend": self.backend,
            "findings": [finding.to_dict() for finding in self.findings],
            "telemetry": self.telemetry.to_dict(),
            "error": self.error,
        }
