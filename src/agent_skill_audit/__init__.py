"""Audit AI agent skill directories for structural and safety problems."""

from .audit import AuditResult, Finding, SkillReport, audit, parse_frontmatter
from .baseline import fingerprint
from .sarif import build_sarif

__version__ = "0.2.1"
__all__ = [
    "AuditResult",
    "Finding",
    "SkillReport",
    "audit",
    "build_sarif",
    "fingerprint",
    "parse_frontmatter",
    "__version__",
]
