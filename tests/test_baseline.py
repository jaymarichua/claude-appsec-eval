from pathlib import Path

from claude_appsec_eval.backends.baseline import BaselineReviewer
from claude_appsec_eval.corpus import load_corpus

CORPUS = Path(__file__).resolve().parents[1] / "benchmarks" / "cases"


def test_baseline_detects_each_true_positive_cwe() -> None:
    reviewer = BaselineReviewer()
    for case in load_corpus(CORPUS):
        if not case.is_true_positive:
            continue
        result = reviewer.review(case)
        reported = {finding.cwe for finding in result.findings}
        expected = {item.cwe for item in case.expected}
        assert expected <= reported, f"{case.id}: expected {expected}, got {reported}"


def test_baseline_is_silent_on_negative_controls() -> None:
    reviewer = BaselineReviewer()
    for case in load_corpus(CORPUS):
        if not case.is_negative_control:
            continue
        result = reviewer.review(case)
        assert result.findings == [], f"{case.id}: unexpected {result.findings}"
