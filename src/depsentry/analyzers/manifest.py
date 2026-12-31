"""Manifest parsers for npm (package.json) and Python (pyproject.toml, setup.cfg, METADATA)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from depsentry.analyzers.patterns import (
    DROPPER_CMD_RE,
    RAW_IP_URL_RE,
    REVERSE_SHELL_RE,
    WEBHOOK_PATTERNS,
)
from depsentry.models import Finding
from depsentry.rules import make_finding

INSTALL_HOOKS = {
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "preuninstall",
    "postuninstall",
}

DANGEROUS_HOOK_RE = re.compile(
    r"(?:curl|wget|powershell|pwsh|bash\s+-c|sh\s+-c|cmd\s+/c|node\s+-e|python3?\s+-c|base64\s+-d|eval\s|chmod\s+\+x|nc\s+-|/dev/tcp/)",
    re.I,
)

LOCAL_SCRIPT_REF_RE = re.compile(r"""(?:node|python3?|sh|bash)\s+["']?([./\w-]+\.(?:js|cjs|mjs|py|sh))["']?""")


@dataclass
class PackageMetadata:
    name: str = ""
    version: str = ""
    ecosystem: str = "unknown"
    manifest_file: str = ""
    install_scripts: set[str] = field(default_factory=set)


def _find_key_line(text: str, key: str) -> int:
    pattern = re.compile(rf'"{re.escape(key)}"\s*:')
    for idx, line in enumerate(text.splitlines(), start=1):
        if pattern.search(line):
            return idx
    return 1


def analyze_package_json(path: Path, rel_path: str) -> tuple[PackageMetadata, list[Finding]]:
    meta = PackageMetadata(ecosystem="npm", manifest_file=rel_path)
    findings: list[Finding] = []
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return meta, findings

    if not isinstance(data, dict):
        return meta, findings

    meta.name = str(data.get("name") or "")
    meta.version = str(data.get("version") or "")

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook, cmd in scripts.items():
            if hook not in INSTALL_HOOKS or not isinstance(cmd, str):
                continue
            cmd_s = cmd.strip()
            if not cmd_s:
                continue
            line = _find_key_line(raw, hook)

            for m in LOCAL_SCRIPT_REF_RE.finditer(cmd_s):
                ref = m.group(1).lstrip("./")
                meta.install_scripts.add(ref)

            if DROPPER_CMD_RE.search(cmd_s):
                findings.append(
                    make_finding(
                        "DS-018",
                        rel_path,
                        line,
                        f"Install hook '{hook}' downloads and executes a remote payload.",
                        snippet=f'"{hook}": "{cmd_s}"',
                        evidence=cmd_s[:140],
                    )
                )
            if REVERSE_SHELL_RE.search(cmd_s):
                findings.append(
                    make_finding(
                        "DS-017",
                        rel_path,
                        line,
                        f"Install hook '{hook}' contains a reverse shell command.",
                        snippet=f'"{hook}": "{cmd_s}"',
                        evidence=cmd_s[:140],
                    )
                )
            if DANGEROUS_HOOK_RE.search(cmd_s):
                findings.append(
                    make_finding(
                        "DS-001",
                        rel_path,
                        line,
                        f"Install hook '{hook}' runs a shell/network/inline command during package install.",
                        snippet=f'"{hook}": "{cmd_s}"',
                        evidence=f"{hook}: {cmd_s[:120]}",
                    )
                )
            else:
                findings.append(
                    make_finding(
                        "DS-002",
                        rel_path,
                        line,
                        f"Package defines '{hook}' lifecycle script that runs automatically during npm install.",
                        snippet=f'"{hook}": "{cmd_s}"',
                        evidence=f"{hook}: {cmd_s[:120]}",
                    )
                )

            for pat, label in WEBHOOK_PATTERNS:
                if pat.search(cmd_s):
                    findings.append(
                        make_finding(
                            "DS-013",
                            rel_path,
                            line,
                            f"Install hook '{hook}' references {label}.",
                            snippet=f'"{hook}": "{cmd_s}"',
                            evidence=label,
                        )
                    )
            ip_m = RAW_IP_URL_RE.search(cmd_s)
            if ip_m:
                findings.append(
                    make_finding(
                        "DS-015",
                        rel_path,
                        line,
                        f"Install hook '{hook}' connects to raw IP address {ip_m.group(1)}.",
                        snippet=f'"{hook}": "{cmd_s}"',
                        evidence=ip_m.group(0),
                    )
                )

    return meta, findings


def parse_python_metadata(root: Path) -> PackageMetadata:
    meta = PackageMetadata(ecosystem="pypi")

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        text = pyproject.read_text(encoding="utf-8", errors="replace")
        m_name = re.search(r"""(?m)^\s*name\s*=\s*["']([^"']+)["']""", text)
        m_ver = re.search(r"""(?m)^\s*version\s*=\s*["']([^"']+)["']""", text)
        if m_name:
            meta.name = m_name.group(1)
            meta.manifest_file = "pyproject.toml"
        if m_ver:
            meta.version = m_ver.group(1)

    setup_py = root / "setup.py"
    if not meta.name and setup_py.is_file():
        text = setup_py.read_text(encoding="utf-8", errors="replace")
        m_name = re.search(r"""\bname\s*=\s*["']([^"']+)["']""", text)
        m_ver = re.search(r"""\bversion\s*=\s*["']([^"']+)["']""", text)
        if m_name:
            meta.name = m_name.group(1)
            meta.manifest_file = "setup.py"
        if m_ver:
            meta.version = m_ver.group(1)

    if not meta.name:
        candidates = list(root.glob("PKG-INFO")) + list(root.glob("*.dist-info/METADATA"))
        for cand in candidates:
            text = cand.read_text(encoding="utf-8", errors="replace")
            m_name = re.search(r"(?m)^Name:\s*(.+)$", text)
            m_ver = re.search(r"(?m)^Version:\s*(.+)$", text)
            if m_name:
                meta.name = m_name.group(1).strip()
                meta.manifest_file = str(cand.relative_to(root))
                if m_ver:
                    meta.version = m_ver.group(1).strip()
                break

    return meta
