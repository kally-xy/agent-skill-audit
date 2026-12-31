"""SARIF 2.1.0 output for code-scanning consumers.

SARIF (Static Analysis Results Interchange Format) is the JSON format
GitHub code scanning and similar dashboards ingest, so a skills
repository can surface audit findings as alerts instead of log text.
This module renders an :class:`~agent_skill_audit.audit.AuditResult`
as a minimal, valid SARIF log: one run, one rule per finding code,
one result per finding.

Severity mapping: ``error`` -> ``error``, ``warning`` -> ``warning``,
``info`` -> ``note`` (SARIF has no ``info`` level). Each result
carries the baseline fingerprint as a ``partialFingerprints`` entry,
so dashboards can track the same finding across runs even when its
line number moves.
"""

from __future__ import annotations

from pathlib import Path

from .audit import AuditResult, Finding
from .baseline import fingerprint

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "agent-skill-audit"
TOOL_URI = "https://github.com/kally-xy/agent-skill-audit"
FINGERPRINT_KEY = "agentSkillAudit/v1"

_LEVELS = {"error": "error", "warning": "warning", "info": "note"}
_SEVERITY_RANK = {"info": 0, "warning": 1, "error": 2}


def _rule_name(code: str) -> str:
    """SARIF rule names are PascalCase by convention."""
    return "".join(part.capitalize() for part in code.split("-") if part)


def _rules(findings: list[Finding]) -> list[dict]:
    """One rule per finding code, at the worst severity seen for it."""
    worst: dict[str, str] = {}
    for finding in findings:
        current = worst.get(finding.code)
        if current is None or _SEVERITY_RANK[finding.severity] > _SEVERITY_RANK[current]:
            worst[finding.code] = finding.severity
    rules = []
    for code in sorted(worst):
        rules.append({
            "id": code,
            "name": _rule_name(code),
            "shortDescription": {"text": code.replace("-", " ")},
            "fullDescription": {
                "text": f"agent-skill-audit finding '{code}' "
                        f"(see the result message for details)"},
            "defaultConfiguration": {"level": _LEVELS[worst[code]]},
            "properties": {"severity": worst[code], "tags": ["security"]},
        })
    return rules


def _uris(finding: Finding, root: str) -> list[str]:
    """Artifact URIs for a finding, relative and forward-slashed.

    Most paths are already relative to the scan root. A few findings
    name several directories (duplicate skill names) or the absolute
    root itself (no skills found); those are split / relativised so
    every URI is a plain relative path a dashboard can resolve.
    """
    if finding.code == "duplicate-name":
        paths = [p.strip() for p in finding.path.split(",") if p.strip()]
    else:
        paths = [finding.path]
    uris = []
    for path in paths:
        candidate = Path(path)
        if candidate.is_absolute():
            try:
                path = str(candidate.relative_to(root))
            except ValueError:
                path = candidate.name or "."
        uris.append(path.replace("\\", "/") or ".")
    return uris or ["."]


def _result(finding: Finding, root: str, rule_index: int) -> dict:
    locations = []
    for uri in _uris(finding, root):
        physical: dict = {"artifactLocation": {"uri": uri}}
        if finding.line:
            physical["region"] = {"startLine": finding.line}
        locations.append({"physicalLocation": physical})
    return {
        "ruleId": finding.code,
        "ruleIndex": rule_index,
        "level": _LEVELS[finding.severity],
        "message": {"text": f"[{finding.skill}] {finding.message}"},
        "locations": locations,
        "partialFingerprints": {FINGERPRINT_KEY: fingerprint(finding)},
        "properties": {"skill": finding.skill, "severity": finding.severity},
    }


def build_sarif(result: AuditResult, *, version: str | None = None,
                suppressed: int | None = None,
                stale_baseline_entries: int | None = None) -> dict:
    """Render *result* as a SARIF 2.1.0 log (a plain ``dict``)."""
    rules = _rules(result.findings)
    rule_index = {rule["id"]: index for index, rule in enumerate(rules)}
    driver: dict = {
        "name": TOOL_NAME,
        "informationUri": TOOL_URI,
        "rules": rules,
    }
    if version:
        driver["version"] = version
        driver["semanticVersion"] = version
    properties: dict = {
        "root": result.root,
        "skillCount": len(result.skills),
        "counts": result.counts,
    }
    if suppressed is not None:
        properties["suppressed"] = suppressed
    if stale_baseline_entries is not None:
        properties["staleBaselineEntries"] = stale_baseline_entries
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": driver},
            "results": [
                _result(finding, result.root, rule_index[finding.code])
                for finding in result.findings
            ],
            "properties": properties,
        }],
    }
