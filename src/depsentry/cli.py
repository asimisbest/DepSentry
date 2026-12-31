"""Command-line interface for DepSentry."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from depsentry import __version__
from depsentry.models import Severity
from depsentry.reporters import format_json, format_sarif, format_terminal
from depsentry.rules import RULES
from depsentry.scanner import scan_target


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="depsentry",
        description="Catch malicious npm and PyPI packages before you install them.",
    )
    parser.add_argument("--version", action="version", version=f"depsentry {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan local packages, archives, or registry packages")
    scan_p.add_argument(
        "targets",
        nargs="+",
        help="Package directory, archive (.tgz/.tar.gz/.whl/.zip), or registry spec (npm:<pkg>, pypi:<pkg>)",
    )
    scan_p.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text)",
    )
    scan_p.add_argument("-o", "--output", help="Write report to a file instead of stdout")
    scan_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Exit with code 1 if any finding is at least this severity (default: high)",
    )
    scan_p.add_argument(
        "--max-score",
        type=int,
        default=None,
        help="Exit with code 1 if any package risk score exceeds this value (0-100)",
    )
    scan_p.add_argument(
        "--min-severity",
        choices=("critical", "high", "medium", "low"),
        default=None,
        help="Hide findings below this severity",
    )
    scan_p.add_argument(
        "--disable",
        action="append",
        default=[],
        metavar="RULE",
        help="Disable a rule ID (e.g. --disable DS-012). Can be repeated.",
    )
    scan_p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output",
    )

    sub.add_parser("rules", help="List all detection rules")
    return parser


def _cmd_rules() -> int:
    print(f"{'ID':<8} {'SEVERITY':<10} {'CATEGORY':<14} {'CWE':<10} TITLE")
    print("-" * 82)
    for r in RULES.values():
        print(f"{r.id:<8} {r.severity.value.upper():<10} {r.category.value:<14} {r.cwe:<10} {r.title}")
    print(f"\n{len(RULES)} rules loaded.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        return _cmd_rules()

    min_sev = Severity.from_str(args.min_severity) if args.min_severity else None
    disabled = set(args.disable or [])

    reports = []
    for target in args.targets:
        try:
            reports.append(scan_target(target, disabled_rules=disabled, min_severity=min_sev))
        except Exception as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    force_color = bool(os.environ.get("FORCE_COLOR"))
    use_color = (not args.no_color) and (args.output is None) and (sys.stdout.isatty() or force_color)
    if args.format == "json":
        rendered = format_json(reports)
    elif args.format == "sarif":
        rendered = format_sarif(reports)
    else:
        rendered = format_terminal(reports, color=use_color)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    should_fail = False
    if args.fail_on != "none":
        threshold = Severity.from_str(args.fail_on)
        for rep in reports:
            max_sev = rep.max_severity()
            if max_sev is not None and max_sev.rank >= threshold.rank:
                should_fail = True
                break

    if args.max_score is not None:
        for rep in reports:
            if rep.risk_score > args.max_score:
                should_fail = True
                break

    return 1 if should_fail else 0
