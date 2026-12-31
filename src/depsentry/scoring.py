"""Risk scoring and multi-stage attack correlation."""

from __future__ import annotations

from depsentry.models import Category, Finding


def compute_risk_score(findings: list[Finding]) -> tuple[int, str, list[str]]:
    """Compute a 0-100 risk score with diminishing returns per rule and attack-chain synergy."""
    if not findings:
        return 0, "clean", []

    by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    score = 0.0
    for rule_findings in by_rule.values():
        base = rule_findings[0].weight
        score += base
        if len(rule_findings) >= 2:
            score += base * 0.35
        if len(rule_findings) >= 3:
            score += min(len(rule_findings) - 2, 3) * (base * 0.15)

    categories = {f.category for f in findings}
    synergy_notes: list[str] = []

    if Category.INSTALL in categories and (
        Category.CREDENTIALS in categories or Category.EXFILTRATION in categories
    ):
        score += 18
        synergy_notes.append("Install-time hook combined with credential/network activity")

    if Category.CREDENTIALS in categories and Category.EXFILTRATION in categories:
        score += 15
        synergy_notes.append("Credential/env collection paired with outbound exfiltration")

    if Category.OBFUSCATION in categories and (
        Category.EXECUTION in categories or Category.EXFILTRATION in categories
    ):
        score += 12
        synergy_notes.append("Obfuscated payload paired with execution or exfiltration")

    final_score = min(100, int(round(score)))

    if final_score >= 75:
        level = "critical"
    elif final_score >= 50:
        level = "high"
    elif final_score >= 25:
        level = "medium"
    else:
        level = "low"

    return final_score, level, synergy_notes
