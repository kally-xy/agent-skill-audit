"""Audit AI agent skill directories for structural and safety problems."""

from .audit import AuditResult, Finding, SkillReport, audit, parse_frontmatter
from .baseline import fingerprint

__version__ = "0.2.1"
__all__ = [
    "AuditResult",
    "Finding",
    "SkillReport",
    "audit",
    "fingerprint",
    "parse_frontmatter",
    "__version__",
]
