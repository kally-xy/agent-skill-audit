"""Core auditing logic for agent skill directories.

A *skill* is a directory containing a ``SKILL.md`` file with YAML
frontmatter (at minimum ``name`` and ``description``) plus any supporting
files (scripts, references, assets). This module scans a tree of skills
and reports structural problems and risky content. It never executes
anything it finds.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}

# Patterns that suggest a script does something a reviewer should look at
# before an agent is allowed to run it. These are heuristics, not proof of
# malice: every hit is reported for a human to judge.
RISKY_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("pipe-to-shell", re.compile(r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b"),
     "downloads remote code and pipes it straight into a shell"),
    ("destructive-rm", re.compile(r"\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(/|~|\$HOME)(\s|$)"),
     "recursive/forced delete aimed at /, ~ or $HOME"),
    ("chmod-777", re.compile(r"\bchmod\s+(-R\s+)?777\b"),
     "makes files world-writable"),
    ("eval-exec", re.compile(r"\b(eval|exec)\s*\("),
     "evaluates code dynamically"),
    ("base64-pipe", re.compile(r"base64\s+(-d|--decode)[^|\n]*\|\s*(ba)?sh\b"),
     "decodes base64 and pipes it into a shell"),
    ("sudo", re.compile(r"(^|\s)sudo\s+\S"),
     "asks for elevated privileges"),
    ("reverse-shell", re.compile(r"(/dev/tcp/|nc\s+(-[a-z]*e|.*\s-e\s)|bash\s+-i\s+>&)"),
     "looks like a reverse shell"),
    ("credential-path", re.compile(r"(\.ssh/id_|~/\.aws/credentials|\.gnupg/|keychain|wallet\.dat)"),
     "references credential or wallet storage"),
]

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("private-key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
     "contains a private key block"),
    ("api-key-assignment", re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password)\s*[:=]\s*['\"][A-Za-z0-9_\-./+]{16,}['\"]"),
     "looks like a hardcoded credential"),
    ("seed-phrase", re.compile(r"(?i)\b(seed phrase|mnemonic|recovery phrase)\s*[:=]"),
     "mentions a seed/mnemonic value"),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "contains an AWS access key id"),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
     "contains a GitHub token"),
]

SCRIPT_SUFFIXES = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".ts", ".rb", ".pl", ".ps1"}
TEXT_SUFFIXES = SCRIPT_SUFFIXES | {
    ".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".env", ".example",
}
MAX_FILE_BYTES = 1_000_000


@dataclass
class Finding:
    severity: str  # info | warning | error
    code: str
    skill: str
    path: str
    message: str
    line: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SkillReport:
    name: str | None
    directory: str
    description: str | None = None
    scripts: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        return data


@dataclass
class AuditResult:
    root: str
    skills: list[SkillReport]
    findings: list[Finding]

    @property
    def counts(self) -> dict[str, int]:
        counts = {"info": 0, "warning": 0, "error": 0}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "skill_count": len(self.skills),
            "counts": self.counts,
            "skills": [s.to_dict() for s in self.skills],
            "findings": [f.to_dict() for f in self.findings],
        }


def parse_frontmatter(text: str) -> dict[str, str] | None:
    """Parse the simple ``key: value`` YAML frontmatter of a SKILL.md.

    Only flat scalar values are supported, which is all the skill format
    requires. Returns ``None`` when there is no frontmatter block.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    data: dict[str, str] = {}
    for line in lines[1:]:
        if line.strip() in ("---", "..."):
            return data
        match = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
        if match:
            value = match.group(2).strip().strip("'\"")
            data[match.group(1)] = value
    return None  # opening --- without a closing one


def discover_skills(root: Path) -> list[Path]:
    """Return every directory under *root* that contains a SKILL.md."""
    if (root / "SKILL.md").is_file():
        return [root]
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".git")]
        if "SKILL.md" in filenames:
            found.append(Path(dirpath))
    return sorted(found)


def _scan_text(skill_name: str, rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for code, pattern, why in RISKY_PATTERNS:
            if pattern.search(line):
                findings.append(Finding(
                    "warning", code, skill_name, rel,
                    f"line {lineno}: {why}", lineno))
        for code, pattern, why in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(Finding(
                    "error", code, skill_name, rel,
                    f"line {lineno}: {why}", lineno))
    return findings


def audit_skill(directory: Path, root: Path) -> SkillReport:
    rel_dir = str(directory.relative_to(root)) if directory != root else "."
    skill_md = directory / "SKILL.md"
    report = SkillReport(name=None, directory=rel_dir)
    fallback_name = directory.name

    try:
        text = skill_md.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        report.findings.append(Finding(
            "error", "unreadable", fallback_name, f"{rel_dir}/SKILL.md",
            f"cannot read SKILL.md: {exc}"))
        return report

    frontmatter = parse_frontmatter(text)
    if frontmatter is None:
        report.findings.append(Finding(
            "error", "missing-frontmatter", fallback_name, f"{rel_dir}/SKILL.md",
            "SKILL.md has no YAML frontmatter block"))
        frontmatter = {}

    name = frontmatter.get("name") or None
    description = frontmatter.get("description") or None
    report.name = name
    report.description = description
    label = name or fallback_name

    if not name:
        report.findings.append(Finding(
            "error", "missing-name", label, f"{rel_dir}/SKILL.md",
            "frontmatter is missing 'name'"))
    elif name != directory.name:
        report.findings.append(Finding(
            "warning", "name-mismatch", label, f"{rel_dir}/SKILL.md",
            f"frontmatter name '{name}' does not match directory '{directory.name}'"))
    if not description:
        report.findings.append(Finding(
            "error", "missing-description", label, f"{rel_dir}/SKILL.md",
            "frontmatter is missing 'description'"))
    elif len(description) < 20:
        report.findings.append(Finding(
            "warning", "short-description", label, f"{rel_dir}/SKILL.md",
            "description is very short; agents rely on it to pick the skill"))

    for dirpath, dirnames, filenames in os.walk(directory):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            rel = str(path.relative_to(root)) if root != directory else str(
                path.relative_to(directory))
            if path.is_symlink():
                report.findings.append(Finding(
                    "warning", "symlink", label, rel,
                    "symlink inside skill; check where it points"))
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size > MAX_FILE_BYTES:
                report.findings.append(Finding(
                    "warning", "oversized-file", label, rel,
                    f"file is {size} bytes (over {MAX_FILE_BYTES})"))
            is_script = path.suffix in SCRIPT_SUFFIXES or os.access(path, os.X_OK)
            if is_script and path.suffix != ".md":
                report.scripts.append(rel)
            if path.suffix in TEXT_SUFFIXES or filename in (".env",):
                try:
                    content = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                report.findings.extend(_scan_text(label, rel, content))
    if report.scripts:
        report.findings.append(Finding(
            "info", "has-scripts", label, rel_dir,
            f"ships {len(report.scripts)} script(s): {', '.join(report.scripts)}"))
    return report


def audit(root: str | Path) -> AuditResult:
    root_path = Path(root).expanduser().resolve()
    if not root_path.is_dir():
        raise NotADirectoryError(f"not a directory: {root_path}")
    skills = [audit_skill(d, root_path) for d in discover_skills(root_path)]

    findings: list[Finding] = []
    for skill in skills:
        findings.extend(skill.findings)

    seen: dict[str, list[str]] = {}
    for skill in skills:
        if skill.name:
            seen.setdefault(skill.name, []).append(skill.directory)
    for name, dirs in sorted(seen.items()):
        if len(dirs) > 1:
            findings.append(Finding(
                "error", "duplicate-name", name, ", ".join(dirs),
                f"skill name '{name}' is used by {len(dirs)} directories"))
    if not skills:
        findings.append(Finding(
            "error", "no-skills", "-", str(root_path),
            "no SKILL.md found under this directory"))

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.skill, f.path, f.line or 0))
    return AuditResult(root=str(root_path), skills=skills, findings=findings)
