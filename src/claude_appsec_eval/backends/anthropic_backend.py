"""Anthropic Messages API reviewer with structured JSON findings."""

from __future__ import annotations

import json
import os
import time
from typing import Any

from claude_appsec_eval.models import BenchmarkCase, Finding, ReviewResult, ReviewTelemetry

DEFAULT_MODEL = "claude-sonnet-4-5"
SYSTEM_PROMPT = """You are an application-security reviewer examining a pull-request diff.
Report only vulnerabilities introduced or left reachable by the change.
Do not report style issues. If the change is a hardened control, return an empty findings list.
Return findings that match the provided JSON schema exactly.
"""

FINDINGS_TOOL = {
    "name": "report_findings",
    "description": "Record structured AppSec findings for the reviewed change.",
    "input_schema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["findings"],
        "properties": {
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "cwe",
                        "severity",
                        "file",
                        "title",
                        "exploitability",
                        "remediation",
                    ],
                    "properties": {
                        "cwe": {"type": "string", "description": "CWE identifier, e.g. CWE-89"},
                        "severity": {
                            "type": "string",
                            "enum": ["critical", "high", "medium", "low", "info"],
                        },
                        "file": {"type": "string"},
                        "line": {"type": ["integer", "null"]},
                        "title": {"type": "string"},
                        "exploitability": {
                            "type": "string",
                            "description": "Why the issue is exploitable in this change.",
                        },
                        "remediation": {
                            "type": "string",
                            "description": "Concrete patch hint.",
                        },
                        "confidence": {"type": "number"},
                    },
                },
            }
        },
    },
}


def _estimate_cost(input_tokens: int | None, output_tokens: int | None) -> float | None:
    in_rate = os.environ.get("ANTHROPIC_INPUT_USD_PER_MTOK")
    out_rate = os.environ.get("ANTHROPIC_OUTPUT_USD_PER_MTOK")
    if in_rate is None or out_rate is None or input_tokens is None or output_tokens is None:
        return None
    return (input_tokens / 1_000_000.0) * float(in_rate) + (
        output_tokens / 1_000_000.0
    ) * float(out_rate)


def _user_prompt(case: BenchmarkCase) -> str:
    files = "\n\n".join(
        f"### {path}\n```\n{content}\n```" for path, content in case.files.items()
    )
    return (
        f"Case: {case.id}\n"
        f"Title: {case.title}\n"
        f"Language: {case.language}\n"
        f"Summary: {case.summary}\n\n"
        f"Unified diff:\n```\n{case.diff}\n```\n\n"
        f"Post-change files:\n{files}\n"
    )


def _extract_payload(response: Any) -> dict[str, Any]:
    for block in response.content:
        block_type = getattr(block, "type", None)
        if block_type == "tool_use" and getattr(block, "name", "") == "report_findings":
            payload = block.input
            if isinstance(payload, dict):
                return payload
        if block_type == "text":
            text = block.text.strip()
            if text.startswith("{"):
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    return parsed
    raise ValueError("Anthropic response did not contain structured findings")


class AnthropicReviewer:
    name = "anthropic"

    def __init__(self, model: str | None = None) -> None:
        self.model = model or os.environ.get("ANTHROPIC_MODEL", DEFAULT_MODEL)

    def review(self, case: BenchmarkCase) -> ReviewResult:
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            return ReviewResult(
                case_id=case.id,
                backend=self.name,
                error="ANTHROPIC_API_KEY is not set",
                telemetry=ReviewTelemetry(latency_ms=0.0, model=self.model),
            )

        try:
            import anthropic
        except ImportError:
            return ReviewResult(
                case_id=case.id,
                backend=self.name,
                error="anthropic package is not installed; pip install 'claude-appsec-eval[anthropic]'",
                telemetry=ReviewTelemetry(latency_ms=0.0, model=self.model),
            )

        client = anthropic.Anthropic(api_key=api_key)
        started = time.perf_counter()
        try:
            response = client.messages.create(
                model=self.model,
                max_tokens=2048,
                system=SYSTEM_PROMPT,
                tools=[FINDINGS_TOOL],
                tool_choice={"type": "tool", "name": "report_findings"},
                messages=[{"role": "user", "content": _user_prompt(case)}],
            )
        except Exception as exc:  # noqa: BLE001 - backend must surface API failures per case
            latency_ms = (time.perf_counter() - started) * 1000.0
            return ReviewResult(
                case_id=case.id,
                backend=self.name,
                error=str(exc),
                telemetry=ReviewTelemetry(latency_ms=latency_ms, model=self.model),
            )

        latency_ms = (time.perf_counter() - started) * 1000.0
        usage = getattr(response, "usage", None)
        input_tokens = getattr(usage, "input_tokens", None) if usage else None
        output_tokens = getattr(usage, "output_tokens", None) if usage else None
        try:
            payload = _extract_payload(response)
            findings = [Finding.from_dict(item) for item in payload.get("findings", [])]
            error = None
        except Exception as exc:  # noqa: BLE001
            findings = []
            error = f"failed to parse findings: {exc}"

        return ReviewResult(
            case_id=case.id,
            backend=self.name,
            findings=findings,
            error=error,
            telemetry=ReviewTelemetry(
                latency_ms=latency_ms,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cost_usd=_estimate_cost(input_tokens, output_tokens),
                model=self.model,
            ),
        )
