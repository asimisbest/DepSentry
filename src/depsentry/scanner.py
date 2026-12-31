"""Main package scanner orchestrating all DepSentry analyzers."""

from __future__ import annotations

import os
import time
from pathlib import Path

from depsentry.analyzers.js_analyzer import analyze_js_file
from depsentry.analyzers.manifest import PackageMetadata, analyze_package_json, parse_python_metadata
from depsentry.analyzers.patterns import (
    CREDENTIAL_PATH_PATTERNS,
    DROPPER_CMD_RE,
    PERSISTENCE_PATTERNS,
    RAW_IP_URL_RE,
    REVERSE_SHELL_RE,
    WEBHOOK_PATTERNS,
)
from depsentry.analyzers.python_ast import analyze_python_file
from depsentry.analyzers.typosquat import check_typosquat
from depsentry.loader import detect_unexpected_binary, load_package_root
from depsentry.models import Finding, PackageReport, Severity
from depsentry.registry import fetch_registry_archive, parse_registry_spec
from depsentry.rules import make_finding
from depsentry.scoring import compute_risk_score

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
JS_EXTENSIONS = {".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx"}
SHELL_EXTENSIONS = {".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd"}


def _analyze_shell_script(path: Path, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return findings

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if DROPPER_CMD_RE.search(line):
            findings.append(make_finding("DS-018", rel_path, idx, "Shell script downloads and executes a remote payload.", snippet=stripped))
        if REVERSE_SHELL_RE.search(line):
            findings.append(make_finding("DS-017", rel_path, idx, "Shell script contains a reverse shell command.", snippet=stripped))
        for pat, label in CREDENTIAL_PATH_PATTERNS:
            if pat.search(line):
                findings.append(make_finding("DS-009", rel_path, idx, f"Shell script accesses {label}.", snippet=stripped))
                break
        for pat, label in WEBHOOK_PATTERNS:
            if pat.search(line):
                findings.append(make_finding("DS-013", rel_path, idx, f"Shell script contacts {label}.", snippet=stripped))
                break
        for pat, label in PERSISTENCE_PATTERNS:
            if pat.search(line):
                findings.append(make_finding("DS-020", rel_path, idx, f"Shell script modifies {label}.", snippet=stripped))
                break
        ip_m = RAW_IP_URL_RE.search(line)
        if ip_m:
            findings.append(make_finding("DS-015", rel_path, idx, f"Shell script connects to raw IP {ip_m.group(1)}.", snippet=stripped))
    return findings


def _scan_directory(
    root: Path,
    target_label: str,
    *,
    initial_findings: list[Finding] | None = None,
    disabled_rules: set[str] | None = None,
    min_severity: Severity | None = None,
    ecosystem_hint: str = "",
    name_hint: str = "",
    version_hint: str = "",
) -> PackageReport:
    t0 = time.perf_counter()
    findings: list[Finding] = list(initial_findings or [])
    disabled = {r.upper() for r in (disabled_rules or set())}

    # 1. Inspect top-level manifests
    npm_meta = PackageMetadata()
    pkg_json = root / "package.json"
    if pkg_json.is_file():
        npm_meta, pkg_findings = analyze_package_json(pkg_json, "package.json")
        findings.extend(pkg_findings)

    py_meta = parse_python_metadata(root)

    # Determine primary metadata
    has_npm = pkg_json.is_file()
    has_py = bool(py_meta.name or (root / "setup.py").is_file() or (root / "pyproject.toml").is_file())
    if ecosystem_hint:
        ecosystem = ecosystem_hint
    elif has_npm and has_py:
        ecosystem = "mixed"
    elif has_npm:
        ecosystem = "npm"
    elif has_py:
        ecosystem = "pypi"
    else:
        ecosystem = "unknown"

    package_name = name_hint or npm_meta.name or py_meta.name or root.name
    version = version_hint or npm_meta.version or py_meta.version
    manifest_file = npm_meta.manifest_file or py_meta.manifest_file or "package.json"

    # 2. Typosquatting check
    typo_finding = check_typosquat(package_name, ecosystem, manifest_file=manifest_file)
    if typo_finding:
        findings.append(typo_finding)

    # 3. Walk all files
    files_scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            rel = str(fpath.relative_to(root)).replace("\\", "/")
            files_scanned += 1

            # Check for unexpected native executables
            bin_finding = detect_unexpected_binary(fpath, rel)
            if bin_finding:
                findings.append(bin_finding)
                continue

            suffix = fpath.suffix.lower()
            if suffix == ".py":
                findings.extend(analyze_python_file(fpath, rel))
            elif suffix in JS_EXTENSIONS:
                is_install = rel in npm_meta.install_scripts or fname in npm_meta.install_scripts
                findings.extend(analyze_js_file(fpath, rel, is_install_script=is_install))
            elif suffix in SHELL_EXTENSIONS:
                findings.extend(_analyze_shell_script(fpath, rel))
            elif fname == "package.json" and rel != "package.json":
                _, sub_findings = analyze_package_json(fpath, rel)
                findings.extend(sub_findings)

    # 4. Filter disabled rules & min severity
    if disabled:
        findings = [f for f in findings if f.rule_id.upper() not in disabled]
    if min_severity is not None:
        findings = [f for f in findings if f.severity.rank >= min_severity.rank]

    # Sort findings: severity desc, file asc, line asc, rule_id asc
    findings.sort(key=lambda f: (-f.severity.rank, f.file, f.line, f.rule_id))

    risk_score, risk_level, synergy_notes = compute_risk_score(findings)
    duration_ms = (time.perf_counter() - t0) * 1000.0

    return PackageReport(
        target=target_label,
        package_name=package_name,
        ecosystem=ecosystem,
        version=version,
        files_scanned=files_scanned,
        findings=findings,
        risk_score=risk_score,
        risk_level=risk_level,
        duration_ms=duration_ms,
        synergy_notes=synergy_notes,
    )


def scan_target(
    target: str,
    *,
    disabled_rules: set[str] | None = None,
    min_severity: Severity | None = None,
) -> PackageReport:
    """Scan a local directory, archive file, or registry spec (npm:<pkg>, pypi:<pkg>)."""
    reg = parse_registry_spec(target)
    if reg is not None:
        eco, name, ver = reg
        with fetch_registry_archive(eco, name, ver) as (archive_path, resolved_ver):
            with load_package_root(archive_path) as (root, archive_findings):
                return _scan_directory(
                    root,
                    target,
                    initial_findings=archive_findings,
                    disabled_rules=disabled_rules,
                    min_severity=min_severity,
                    ecosystem_hint=eco,
                    name_hint=name,
                    version_hint=resolved_ver,
                )

    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    with load_package_root(path) as (root, archive_findings):
        return _scan_directory(
            root,
            target,
            initial_findings=archive_findings,
            disabled_rules=disabled_rules,
            min_severity=min_severity,
        )
