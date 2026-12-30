"""Audit AI agent skill directories for structural and safety problems."""

from .audit import AuditResult, Finding, SkillReport, audit, parse_frontmatter

__version__ = "0.2.0"
__all__ = [
    "AuditResult",
    "Finding",
    "SkillReport",
    "audit",
    "parse_frontmatter",
    "__version__",
]
