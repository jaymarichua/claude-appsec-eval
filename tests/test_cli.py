from pathlib import Path

from claude_appsec_eval.cli import main

CORPUS = Path(__file__).resolve().parents[1] / "benchmarks" / "cases"


def test_cli_baseline_run_passes_gate(tmp_path: Path, capsys) -> None:
    code = main(
        [
            "run",
            "--backend",
            "baseline",
            "--corpus",
            str(CORPUS),
            "--out-dir",
            str(tmp_path),
            "--min-recall",
            "1.0",
            "--max-fpr",
            "0.0",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "gate: PASS" in captured.out
    assert (tmp_path / "report.json").is_file()
    assert (tmp_path / "report.md").is_file()


def test_cli_list_cases(capsys) -> None:
    code = main(["list-cases"])
    captured = capsys.readouterr()
    assert code == 0
    assert "py-sqli-001" in captured.out
    assert captured.out.count("\n") == 16


def test_anthropic_backend_requires_api_key(monkeypatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    from claude_appsec_eval.backends.anthropic_backend import AnthropicReviewer
    from claude_appsec_eval.corpus import load_corpus

    case = load_corpus(CORPUS)[0]
    result = AnthropicReviewer().review(case)
    assert result.error is not None
    assert "ANTHROPIC_API_KEY" in result.error
