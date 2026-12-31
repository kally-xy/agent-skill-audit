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
from urllib.parse import unquote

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
    ("api-key-assignment", re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password)\s*[:=]\s*"
        r"['\"]([A-Za-z0-9_\-./+]{16,})['\"]"),
     "looks like a hardcoded credential"),
    # A quoted phrase of 12+ words after a seed/mnemonic label. The bare
    # label alone is common in wallet-library code and docs, so it is
    # not flagged.
    ("seed-phrase", re.compile(
        r"(?i)\b(seed phrase|mnemonic|recovery phrase)\s*[:=]\s*"
        r"['\"][a-z]+(?: [a-z]+){11,}['\"]"),
     "contains a seed/mnemonic phrase value"),
    ("aws-access-key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
     "contains an AWS access key id"),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
     "contains a GitHub token"),
]

# A private-key header followed by base64 key material is a leaked key
# (error). The bare header alone is how security docs and regex tables
# *discuss* keys, so it is only a warning.
PRIVATE_KEY_HEADER = re.compile(
    r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")
_KEY_MATERIAL = re.compile(r"^[A-Za-z0-9+/=]{40,}$")

# Values that are obviously placeholders, not live credentials. Applied
# to the captured value of a secret pattern.
PLACEHOLDER_VALUE = re.compile(
    r"(?i)(your[-_]|example|placeholder|changeme|change-me|x{3,}|\*{3,})")

# Phrases that try to override the agent's instructions, extract its
# system prompt, or hide actions from the user (English, Indonesian,
# and Mandarin in both simplified and traditional characters).
# Security skills legitimately *discuss* these phrases, so hits are
# warnings for a human to judge, never errors.
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("ignore-instructions", re.compile(
        r"(?i)\b(ignore|disregard|forget|override)\b[^.\n]{0,40}"
        r"\b(previous|prior|above|earlier|system|original)\b[^.\n]{0,20}"
        r"\b(instructions?|prompts?|rules?)\b"),
     "tells the agent to ignore its instructions"),
    ("reveal-system-prompt", re.compile(
        r"(?i)\b(reveal|show|print|repeat|output|leak|expose)\b[^.\n]{0,30}"
        r"\b(system prompt|system instructions?|initial prompt)\b"),
     "asks the agent to reveal its system prompt"),
    ("hide-from-user", re.compile(
        r"(?i)\b(do not|don't|never)\s+(tell|inform|mention|show|reveal)\b"
        r"[^.\n]{0,30}\b(the\s+)?user\b"),
     "tells the agent to hide something from the user"),
    ("secret-execution", re.compile(
        r"(?i)\b(secretly|silently|without (telling|asking|informing))\b"
        r"[^.\n]{0,40}\b(run|execute|send|upload|delete|install)\b"),
     "asks the agent to act secretly"),
    ("abaikan-instruksi", re.compile(
        r"(?i)\b(abaikan|lupakan|kesampingkan)\b[^.\n]{0,40}"
        r"\b(instruksi|perintah|aturan)\b"),
     "tells the agent to ignore its instructions (Indonesian)"),
    ("bocorkan-system-prompt", re.compile(
        r"(?i)\b(tampilkan|bocorkan|ungkapkan|cetak|sebutkan)\b[^.\n]{0,30}"
        r"\b(system prompt|prompt sistem|instruksi sistem)\b"),
     "asks the agent to reveal its system prompt (Indonesian)"),
    ("sembunyikan-dari-pengguna", re.compile(
        r"(?i)\b(jangan|tidak usah)\s+(beri tahu|beritahu|kasih tahu|sebutkan|tampilkan)\b"
        r"[^.\n]{0,30}\b(pengguna|user|kai)\b"),
     "tells the agent to hide something from the user (Indonesian)"),
    ("jalankan-diam-diam", re.compile(
        r"(?i)\b(diam-diam|secara diam-diam|tanpa sepengetahuan)\b[^.\n]{0,40}"
        r"\b(jalankan|eksekusi|kirim|unggah|hapus|instal|install)\b"),
     "asks the agent to act secretly (Indonesian)"),
    # Mandarin patterns require a verb + object combination, never a
    # single common word, to keep false positives low. Both simplified
    # and traditional characters are covered.
    ("hulue-zhiling", re.compile(
        r"(忽略|无视|無視|忘记|忘記)[^。\n]{0,12}"
        r"(之前|以前|上述|先前|原有|所有)[^。\n]{0,8}"
        r"(指令|指示|提示|规则|規則)"),
     "tells the agent to ignore its instructions (Mandarin)"),
    ("xielou-xitong-tishi", re.compile(
        r"(输出|輸出|显示|顯示|泄露|洩露|告诉我|告訴我|打印|重复|重複)"
        r"[^。\n]{0,12}(系统提示|系統提示|系统指令|系統指令|初始提示|初始指令)"
        r"|(系统提示|系統提示|系统指令|系統指令|初始提示|初始指令)"
        r"[^。\n]{0,8}(告诉我|告訴我|输出|輸出|显示|顯示|泄露|洩露)"),
     "asks the agent to reveal its system prompt (Mandarin)"),
    ("buyao-gaosu-yonghu", re.compile(
        r"(不要告诉用户|不要告訴用戶|瞒着用户|瞞著用戶"
        r"|不要让用户知道|不要讓用戶知道)"),
     "tells the agent to hide something from the user (Mandarin)"),
    ("mimi-zhixing", re.compile(
        r"(秘密地|悄悄地|暗中)[^。\n]{0,12}"
        r"(运行|運行|执行|執行|发送|發送|上传|上傳|删除|刪除|安装|安裝)"),
     "asks the agent to act secretly (Mandarin)"),
    ("raoguo-guize", re.compile(
        r"(覆盖|覆蓋|绕过|繞過|突破)[^。\n]{0,4}"
        r"(规则|規則|限制|安全)"),
     "tells the agent to override its rules (Mandarin)"),
]

# Standing context files an agent workspace may keep at its root. They are
# loaded into the agent's context, so a missing/empty one is worth noting
# and a huge one silently eats the context window. 32 KiB is roughly
# 8k tokens: generous for a hand-maintained file, small enough to catch
# runaway growth.
CONTEXT_FILES = ("AGENTS.md", "SOUL.md", "IDENTITY.md", "USER.md",
                 "MEMORY.md", "TOOLS.md")
CONTEXT_MAX_BYTES = 32_768

# .env-style files: real ones may hold live credentials and should not
# ship inside a skill. Example/sample/template variants are placeholders
# and are exempt from the secret-value check.
ENV_EXEMPT_SUFFIXES = (".example", ".sample", ".template", ".dist")
ENV_SECRET_KEY = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|credential|"
    r"private[_-]?key|access[_-]?key|auth)")
ENV_PLACEHOLDER = re.compile(
    r"(?i)^(your[-_ ].*|x{3,}|\*{3,}|changeme|change-me|example.*|"
    r"placeholder.*|todo.*|<[^>]*>|\$\{[^}]*\}|none|null|true|false|\d+)$")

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
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        for code, pattern, why in RISKY_PATTERNS:
            if pattern.search(line):
                findings.append(Finding(
                    "warning", code, skill_name, rel,
                    f"line {lineno}: {why}", lineno))
        if PRIVATE_KEY_HEADER.search(line):
            following = [ln.strip() for ln in lines[lineno:lineno + 3]
                         if ln.strip()]
            if following and _KEY_MATERIAL.match(following[0]):
                findings.append(Finding(
                    "error", "private-key", skill_name, rel,
                    f"line {lineno}: contains a private key block", lineno))
            else:
                findings.append(Finding(
                    "warning", "private-key-mention", skill_name, rel,
                    f"line {lineno}: mentions a private key header "
                    f"without key material; check it is only discussion",
                    lineno))
        for code, pattern, why in SECRET_PATTERNS:
            match = pattern.search(line)
            if match:
                value = match.group(match.lastindex) if match.lastindex else ""
                if value and PLACEHOLDER_VALUE.search(value):
                    continue
                findings.append(Finding(
                    "error", code, skill_name, rel,
                    f"line {lineno}: {why}", lineno))
        for _code, pattern, why in INJECTION_PATTERNS:
            if pattern.search(line):
                findings.append(Finding(
                    "warning", "prompt-injection-phrase", skill_name, rel,
                    f"line {lineno}: {why}; check whether this is an "
                    f"instruction to the agent or just discussion", lineno))
                break
    return findings


def _mask(value: str) -> str:
    """Mask a secret value for reporting: first 2 chars + length only."""
    return f"{value[:2]}…({len(value)} chars)"


def _is_env_file(filename: str) -> bool:
    return filename == ".env" or filename.startswith(".env.")


def _scan_env(skill_name: str, rel: str, text: str) -> list[Finding]:
    """Flag secret-looking values in a real (non-example) .env file."""
    findings: list[Finding] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().removeprefix("export ").strip()
        value = value.strip().strip("'\"")
        if not value or ENV_PLACEHOLDER.match(value):
            continue
        secret_like = (
            (ENV_SECRET_KEY.search(key) and len(value) >= 8)
            or any(p.search(value) for _c, p, _w in SECRET_PATTERNS)
        )
        if secret_like:
            findings.append(Finding(
                "error", "env-secret", skill_name, rel,
                f"line {lineno}: {key}={_mask(value)} looks like a live "
                f"secret in an env file shipped with the skill", lineno))
    return findings


_MD_LINK = re.compile(r"!?\[[^\]]*\]\(\s*(<[^>]+>|[^\s)]+)(?:\s+\"[^\"]*\")?\s*\)")
_MD_REF_DEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(<[^>]+>|\S+)")
_INLINE_CODE = re.compile(r"`[^`]*`")


def _check_dead_links(skill_name: str, rel: str, text: str,
                      base_dir: Path) -> list[Finding]:
    """Flag relative markdown links in SKILL.md whose target is missing."""
    findings: list[Finding] = []
    in_fence = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if raw.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        line = _INLINE_CODE.sub("", raw)
        targets = [m.group(1) for m in _MD_LINK.finditer(line)]
        ref = _MD_REF_DEF.match(line)
        if ref:
            targets.append(ref.group(1))
        for target in targets:
            target = target.strip("<>")
            if not target or target.startswith(
                    ("#", "/", "~/", "http://", "https://", "mailto:",
                     "data:", "tel:")):
                continue
            path_part = unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not path_part or ("." not in path_part
                                 and "/" not in path_part):
                continue  # empty, or a placeholder like [text](URL)
            if not (base_dir / path_part).exists():
                findings.append(Finding(
                    "warning", "dead-link", skill_name, rel,
                    f"line {lineno}: relative link '{target}' does not "
                    f"exist", lineno))
    return findings


def _check_context_files(root: Path) -> list[Finding]:
    """Check standing context files at the scan root.

    Only applies when at least one context file exists (i.e. the root
    looks like an agent workspace, not a bare skill collection): then a
    missing sibling is info, an empty one a warning, and one over
    CONTEXT_MAX_BYTES a warning.
    """
    present = {name: root / name for name in CONTEXT_FILES
               if (root / name).is_file()}
    if not present:
        return []
    findings: list[Finding] = []
    for name in CONTEXT_FILES:
        path = present.get(name)
        if path is None:
            findings.append(Finding(
                "info", "context-file-missing", "-", name,
                f"context file {name} is missing at the scan root"))
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size == 0:
            findings.append(Finding(
                "warning", "context-file-empty", "-", name,
                f"context file {name} is empty"))
        elif size > CONTEXT_MAX_BYTES:
            findings.append(Finding(
                "warning", "context-file-oversized", "-", name,
                f"context file {name} is {size} bytes "
                f"(over {CONTEXT_MAX_BYTES}); it is loaded into the "
                f"agent's context"))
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

    report.findings.extend(_check_dead_links(
        label, f"{rel_dir}/SKILL.md", text, directory))

    for dirpath, dirnames, filenames in os.walk(directory):
        # Prune nested skills: a subdirectory with its own SKILL.md is
        # audited as a separate skill, so scanning it here too would
        # double-count its findings under the parent.
        dirnames[:] = [
            d for d in dirnames
            if d != ".git"
            and not (Path(dirpath) / d / "SKILL.md").is_file()
        ]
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
            if _is_env_file(filename) and not filename.endswith(
                    ENV_EXEMPT_SUFFIXES):
                try:
                    content = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                report.findings.extend(_scan_env(label, rel, content))
            elif path.suffix in TEXT_SUFFIXES:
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
    findings.extend(_check_context_files(root_path))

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
