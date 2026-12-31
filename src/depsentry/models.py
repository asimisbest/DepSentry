"""Core data models for DepSentry."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        return cls(value.strip().lower())


_SEVERITY_RANK = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Category(str, Enum):
    INSTALL = "install"
    OBFUSCATION = "obfuscation"
    CREDENTIALS = "credentials"
    EXFILTRATION = "exfiltration"
    EXECUTION = "execution"
    SUPPLY_CHAIN = "supply_chain"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    category: Category
    cwe: str
    weight: int
    description: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: Category
    file: str
    line: int
    message: str
    cwe: str = ""
    column: int = 1
    snippet: str = ""
    evidence: str = ""
    weight: int = 10

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category.value,
            "file": self.file,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "snippet": self.snippet,
            "evidence": self.evidence,
            "cwe": self.cwe,
        }


@dataclass
class PackageReport:
    target: str
    package_name: str
    ecosystem: str  # "npm", "pypi", "mixed", "unknown"
    version: str = ""
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "clean"
    duration_ms: float = 0.0
    synergy_notes: list[str] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "package_name": self.package_name,
            "ecosystem": self.ecosystem,
            "version": self.version,
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "severity_counts": self.severity_counts,
            "synergy_notes": self.synergy_notes,
            "duration_ms": round(self.duration_ms, 2),
            "findings": [f.to_dict() for f in self.findings],
        }
