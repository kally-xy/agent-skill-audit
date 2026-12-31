"""Baseline suppression for known, accepted findings.

A baseline is a JSON file listing findings a reviewer has already
seen and accepted. Later scans hide those findings so only *new*
ones are reported (and drive the exit code) — the usual way to adopt
a scanner on a collection that already has findings without fixing
them all on day one.

Each finding is identified by a fingerprint: a hash of its skill,
code, path, and message with line numbers normalised away, so moving
code up or down a file does not resurrect an accepted finding.
Identical findings are counted, not deduplicated: accepting two
copies of a finding does not silently accept a third.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from .audit import Finding

BASELINE_VERSION = 1

_LINE_REF = re.compile(r"\bline \d+\b")
_PATH_LINE_REF = re.compile(r"(:)\d+\b")


class BaselineError(Exception):
    """The baseline file is missing, unreadable, or malformed."""


def fingerprint(finding: Finding) -> str:
    """Stable, line-independent identity for one finding."""
    message = _PATH_LINE_REF.sub(r"\1", _LINE_REF.sub("line", finding.message))
    payload = "\0".join((finding.skill, finding.code, finding.path, message))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def write_baseline(path: str | Path, findings: list[Finding]) -> None:
    """Write *findings* to *path* as an accepted-findings baseline."""
    entries = [
        {
            "fingerprint": fingerprint(finding),
            "skill": finding.skill,
            "code": finding.code,
            "path": finding.path,
            "message": finding.message,
        }
        for finding in findings
    ]
    entries.sort(key=lambda e: (e["skill"], e["code"], e["path"], e["fingerprint"]))
    data = {"version": BASELINE_VERSION, "findings": entries}
    try:
        Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        raise BaselineError(f"cannot write baseline {path}: {exc}") from exc


def load_baseline(path: str | Path) -> Counter:
    """Return the accepted fingerprints in *path*, with their counts."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BaselineError(f"baseline {path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise BaselineError(
            f"baseline {path} must be a JSON object with a 'findings' list")
    if data.get("version") != BASELINE_VERSION:
        raise BaselineError(
            f"baseline {path} has unsupported version {data.get('version')!r} "
            f"(expected {BASELINE_VERSION})")
    counts: Counter = Counter()
    for entry in data["findings"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("fingerprint"), str):
            raise BaselineError(
                f"baseline {path} has an entry without a fingerprint")
        counts[entry["fingerprint"]] += 1
    return counts


def apply_baseline(
    findings: list[Finding], accepted: Counter
) -> tuple[list[Finding], int, int]:
    """Split *findings* into (new, suppressed count, stale baseline count).

    A baseline entry is stale when no current finding matches it —
    the accepted problem was fixed (or moved to another skill/path),
    so the entry can be pruned by rewriting the baseline.
    """
    remaining = Counter(accepted)
    new: list[Finding] = []
    suppressed = 0
    for finding in findings:
        fp = fingerprint(finding)
        if remaining[fp] > 0:
            remaining[fp] -= 1
            suppressed += 1
        else:
            new.append(finding)
    return new, suppressed, sum(remaining.values())
