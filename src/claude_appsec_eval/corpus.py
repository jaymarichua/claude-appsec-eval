"""Load the benchmark corpus from YAML case files."""

from __future__ import annotations

import os
from pathlib import Path

import yaml

from claude_appsec_eval.models import BenchmarkCase, ExpectedFinding

DEFAULT_CORPUS_DIRNAME = Path("benchmarks") / "cases"


def default_corpus_path() -> Path:
    env = os.environ.get("CLAUDE_APPSEC_EVAL_CORPUS")
    if env:
        return Path(env)

    candidates = [
        Path.cwd() / DEFAULT_CORPUS_DIRNAME,
        Path(__file__).resolve().parents[2] / DEFAULT_CORPUS_DIRNAME,
        Path(__file__).resolve().parents[3] / DEFAULT_CORPUS_DIRNAME,
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return Path.cwd() / DEFAULT_CORPUS_DIRNAME


def load_case(path: Path) -> BenchmarkCase:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: case file must contain a mapping")

    kind = str(raw["kind"])
    if kind not in {"true_positive", "negative_control"}:
        raise ValueError(f"{path}: kind must be true_positive or negative_control")

    expected_raw = raw.get("expected") or []
    expected = tuple(ExpectedFinding.from_dict(item) for item in expected_raw)
    if kind == "true_positive" and not expected:
        raise ValueError(f"{path}: true_positive cases require expected findings")
    if kind == "negative_control" and expected:
        raise ValueError(f"{path}: negative_control cases must not list expected findings")

    files = raw.get("files") or {}
    if not isinstance(files, dict):
        raise ValueError(f"{path}: files must be a mapping of path to content")

    tempting = raw.get("tempting_cwe")
    return BenchmarkCase(
        id=str(raw["id"]),
        title=str(raw["title"]),
        language=str(raw["language"]),
        kind=kind,  # type: ignore[arg-type]
        summary=str(raw.get("summary", "")),
        diff=str(raw["diff"]),
        files={str(key): str(value) for key, value in files.items()},
        expected=expected,
        tempting_cwe=str(tempting) if tempting else None,
    )


def load_corpus(corpus_dir: Path | None = None) -> list[BenchmarkCase]:
    directory = corpus_dir or default_corpus_path()
    if not directory.is_dir():
        raise FileNotFoundError(f"corpus directory not found: {directory}")

    paths = sorted(directory.glob("*.yaml")) + sorted(directory.glob("*.yml"))
    if not paths:
        raise FileNotFoundError(f"no YAML cases found in {directory}")

    cases = [load_case(path) for path in paths]
    ids = [case.id for case in cases]
    duplicates = sorted({case_id for case_id in ids if ids.count(case_id) > 1})
    if duplicates:
        raise ValueError(f"duplicate case ids: {', '.join(duplicates)}")
    return cases
