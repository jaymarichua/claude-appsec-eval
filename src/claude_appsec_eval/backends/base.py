"""Reviewer backend protocol."""

from __future__ import annotations

from typing import Protocol

from claude_appsec_eval.models import BenchmarkCase, ReviewResult


class Reviewer(Protocol):
    name: str

    def review(self, case: BenchmarkCase) -> ReviewResult:
        """Return structured findings for a single benchmark case."""
