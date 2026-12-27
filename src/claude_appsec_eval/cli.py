"""Command-line interface for claude-appsec-eval."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from eval.engine import evaluate_corpus
from eval.gate import GateConfig

from claude_appsec_eval.corpus import default_corpus_path, load_corpus
from claude_appsec_eval.mapping.controls import map_cwe


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="claude-appsec-eval",
        description=(
            "Evaluate AppSec pull-request reviewers against a labelled corpus "
            "of diffs and negative controls."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Review every case and score the backend.")
    run.add_argument(
        "--backend",
        choices=("baseline", "anthropic"),
        default="baseline",
        help="Reviewer backend. baseline runs offline; anthropic requires ANTHROPIC_API_KEY.",
    )
    run.add_argument("--corpus", type=Path, default=None, help="Directory of YAML cases.")
    run.add_argument(
        "--out-dir",
        type=Path,
        default=Path("reports"),
        help="Directory for JSON and Markdown reports.",
    )
    run.add_argument("--min-recall", type=float, default=None)
    run.add_argument("--max-fpr", type=float, default=None)
    run.add_argument("--min-precision", type=float, default=None)
    run.add_argument(
        "--no-gate-on-errors",
        action="store_true",
        help="Do not fail the process solely because a case returned a backend error.",
    )

    sub.add_parser("list-cases", help="Print corpus case identifiers.")

    mapped = sub.add_parser("map-cwe", help="Print OWASP and Australian control mappings for a CWE.")
    mapped.add_argument("cwe")

    return parser


def _cmd_run(args: argparse.Namespace) -> int:
    gate_requested = any(
        value is not None for value in (args.min_recall, args.max_fpr, args.min_precision)
    )
    gate_config = None
    if gate_requested:
        gate_config = GateConfig(
            min_recall=args.min_recall,
            max_fpr=args.max_fpr,
            min_precision=args.min_precision,
        )
    metrics, gate, table = evaluate_corpus(
        backend=args.backend,
        corpus_dir=args.corpus,
        out_dir=args.out_dir,
        gate_config=gate_config,
    )
    sys.stdout.write(table)
    if gate is None:
        return 1 if metrics.errors else 0
    if args.no_gate_on_errors and gate.failures:
        remaining = [item for item in gate.failures if "backend errors" not in item]
        return 0 if not remaining else 1
    return 0 if gate.passed else 1


def _cmd_list_cases() -> int:
    cases = load_corpus(default_corpus_path())
    for case in cases:
        sys.stdout.write(f"{case.id}\t{case.kind}\t{case.language}\t{case.title}\n")
    return 0


def _cmd_map_cwe(cwe: str) -> int:
    mapping = map_cwe(cwe)
    sys.stdout.write(f"{mapping.cwe}\n")
    if mapping.owasp_id:
        sys.stdout.write(f"OWASP {mapping.owasp_id} {mapping.owasp_name}\n")
    else:
        sys.stdout.write("OWASP unmapped\n")
    for item in mapping.cps234:
        sys.stdout.write(f"{item['id']}: {item['title']}\n")
    if mapping.essential_eight:
        for item in mapping.essential_eight:
            sys.stdout.write(f"Essential Eight: {item['title']}\n")
    else:
        sys.stdout.write("Essential Eight: no direct strategy mapping\n")
    sys.stdout.write(mapping.notes + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "list-cases":
        return _cmd_list_cases()
    if args.command == "map-cwe":
        return _cmd_map_cwe(args.cwe)
    parser.error(f"unknown command {args.command}")
    return 2
