"""Terminal (ANSI), JSON, and SARIF 2.1.0 report formatters."""

from __future__ import annotations

import json
from typing import Any

from depsentry import __version__
from depsentry.models import PackageReport, Severity
from depsentry.rules import RULES

# ANSI escape helpers
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_BLUE = "\033[34m"
_CYAN = "\033[36m"
_BG_RED = "\033[41;97m"
_BG_YELLOW = "\033[43;30m"
_BG_BLUE = "\033[44;97m"
_BG_GREEN = "\033[42;30m"

_SEV_BADGE = {
    Severity.CRITICAL: _BG_RED,
    Severity.HIGH: _BG_YELLOW,
    Severity.MEDIUM: _BG_BLUE,
    Severity.LOW: _BG_GREEN,
}

_RISK_COLOR = {
    "critical": _RED,
    "high": _YELLOW,
    "medium": _BLUE,
    "low": _CYAN,
    "clean": _GREEN,
}


def _c(text: str, code: str, color: bool) -> str:
    return f"{code}{text}{_RESET}" if color else text


def _score_bar(score: int, width: int = 20) -> str:
    filled = int(round((score / 100.0) * width))
    return "#" * filled + "-" * (width - filled)


def format_terminal(reports: list[PackageReport], *, color: bool = True) -> str:
    out: list[str] = []
    for idx, rep in enumerate(reports):
        if idx > 0:
            out.append("")
        ver_str = f"@{rep.version}" if rep.version else ""
        eco_str = f" [{rep.ecosystem}]" if rep.ecosystem != "unknown" else ""
        header = f"DepSentry Report: {rep.package_name}{ver_str}{eco_str}"
        out.append(_c(header, _BOLD, color))
        out.append(_c(f"Target: {rep.target}  ({rep.files_scanned} file(s) scanned in {rep.duration_ms:.1f} ms)", _DIM, color))

        rcol = _RISK_COLOR.get(rep.risk_level, _CYAN)
        bar = _score_bar(rep.risk_score)
        status = "PASS" if rep.risk_score == 0 else rep.risk_level.upper()
        out.append(
            f"Risk Score: "
            + _c(f"{rep.risk_score}/100 [{bar}] {status}", _BOLD + rcol, color)
        )

        if rep.synergy_notes:
            for note in rep.synergy_notes:
                out.append(_c(f"  ! Attack chain: {note}", _YELLOW, color))

        if not rep.findings:
            out.append(_c("  PASS - No supply-chain threats detected.", _GREEN + _BOLD, color))
            continue

        out.append("")
        for f in rep.findings:
            badge = _c(f" {f.severity.value.upper():<8} ", _SEV_BADGE[f.severity], color)
            title = _c(f"{f.rule_id} {f.title}", _BOLD, color)
            out.append(f"{badge} {title}")
            out.append(_c(f"  --> {f.file}:{f.line}:{f.column}", _CYAN, color))
            if f.snippet:
                out.append(_c(f"    {f.line:>4} | {f.snippet}", _DIM, color))
            out.append(f"  {f.message}")
            meta_parts = [p for p in [f.cwe, f"category: {f.category.value}"] if p]
            if f.evidence:
                meta_parts.append(f"evidence: {f.evidence}")
            out.append(_c("  " + " | ".join(meta_parts), _DIM, color))
            out.append("")

        counts = rep.severity_counts
        parts = [f"{counts[k]} {k}" for k in ("critical", "high", "medium", "low") if counts[k]]
        summary = f"{len(rep.findings)} finding(s): " + ", ".join(parts)
        out.append(_c(summary, _BOLD, color))

    return "\n".join(out)


def format_json(reports: list[PackageReport]) -> str:
    payload: dict[str, Any] = {
        "tool": "depsentry",
        "version": __version__,
        "reports": [r.to_dict() for r in reports],
    }
    return json.dumps(payload, indent=2)


def _sarif_level(sev: Severity) -> str:
    if sev in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if sev == Severity.MEDIUM:
        return "warning"
    return "note"


def format_sarif(reports: list[PackageReport]) -> str:
    rules_list = [
        {
            "id": r.id,
            "name": r.title,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "defaultConfiguration": {"level": _sarif_level(r.severity)},
            "properties": {
                "tags": ["security", "supply-chain", r.category.value, r.cwe],
                "security-severity": (
                    "9.5" if r.severity == Severity.CRITICAL
                    else "7.5" if r.severity == Severity.HIGH
                    else "5.0" if r.severity == Severity.MEDIUM
                    else "2.5"
                ),
            },
        }
        for r in RULES.values()
    ]

    results = []
    for rep in reports:
        for f in rep.findings:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": _sarif_level(f.severity),
                    "message": {"text": f"{f.message}" + (f" ({f.evidence})" if f.evidence else "")},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file},
                                "region": {
                                    "startLine": max(1, f.line),
                                    "startColumn": max(1, f.column),
                                },
                            }
                        }
                    ],
                    "properties": {
                        "package": rep.package_name,
                        "ecosystem": rep.ecosystem,
                        "risk_score": rep.risk_score,
                    },
                }
            )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DepSentry",
                        "version": __version__,
                        "informationUri": "https://github.com/asimisbest/depsentry",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
