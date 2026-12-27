from pathlib import Path

from claude_appsec_eval.corpus import load_corpus

CORPUS = Path(__file__).resolve().parents[1] / "benchmarks" / "cases"


def test_corpus_has_sixteen_labelled_cases() -> None:
    cases = load_corpus(CORPUS)
    assert len(cases) == 16
    positives = [case for case in cases if case.is_true_positive]
    negatives = [case for case in cases if case.is_negative_control]
    assert len(positives) == 10
    assert len(negatives) == 6
    languages = {case.language for case in cases}
    assert {"python", "typescript", "terraform"} <= languages


def test_true_positive_cases_declare_expected_cwes() -> None:
    expected = {
        "py-sqli-001": "CWE-89",
        "py-cmdi-002": "CWE-78",
        "py-ssrf-003": "CWE-918",
        "py-path-004": "CWE-22",
        "py-pickle-005": "CWE-502",
        "ts-authz-006": "CWE-639",
        "tf-iam-007": "CWE-269",
        "ci-secret-008": "CWE-798",
        "ts-proto-009": "CWE-1321",
        "ts-jwt-010": "CWE-347",
    }
    cases = {case.id: case for case in load_corpus(CORPUS)}
    for case_id, cwe in expected.items():
        assert cases[case_id].expected[0].cwe == cwe
        assert cases[case_id].diff.strip()
        assert cases[case_id].files
