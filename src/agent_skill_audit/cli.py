"""Command line interface for agent-skill-audit."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .audit import SEVERITY_ORDER, audit
from .baseline import BaselineError, apply_baseline, load_baseline, write_baseline
from .sarif import build_sarif

ICONS = {"error": "ERROR", "warning": "WARN ", "info": "INFO "}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-skill-audit",
        description="Audit a directory of AI agent skills (SKILL.md folders) "
                    "for structural problems and risky content. "
                    "Read-only: nothing found is ever executed.",
    )
    parser.add_argument("path", nargs="?", default=".",
                        help="directory containing skills (default: current directory)")
    parser.add_argument("--format", choices=("text", "json", "sarif"),
                        default="text",
                        help="output format (default: text); sarif is "
                             "SARIF 2.1.0 for GitHub code scanning")
    parser.add_argument("--fail-on", choices=("error", "warning", "info", "never"),
                        default="error",
                        help="lowest severity that makes the exit code 1 "
                             "(default: error)")
    parser.add_argument("--quiet", action="store_true",
                        help="only print the summary line")
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--baseline", metavar="FILE",
                          help="hide findings accepted in this baseline file; "
                               "only new findings are reported and counted "
                               "toward the exit code")
    baseline.add_argument("--write-baseline", metavar="FILE",
                          help="write all current findings to FILE as an "
                               "accepted-findings baseline and exit 0")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = audit(args.path)
    except NotADirectoryError as exc:
        print(f"agent-skill-audit: {exc}", file=sys.stderr)
        return 2

    suppressed = stale = 0
    try:
        if args.write_baseline:
            write_baseline(args.write_baseline, result.findings)
            print(f"wrote baseline with {len(result.findings)} accepted "
                  f"finding(s) to {args.write_baseline}")
            return 0
        if args.baseline:
            accepted = load_baseline(args.baseline)
            new, suppressed, stale = apply_baseline(result.findings, accepted)
            new_ids = {id(finding) for finding in new}
            result.findings = new
            for skill in result.skills:
                skill.findings = [f for f in skill.findings if id(f) in new_ids]
    except BaselineError as exc:
        print(f"agent-skill-audit: {exc}", file=sys.stderr)
        return 2

    counts = result.counts
    if args.format == "sarif":
        data = build_sarif(
            result, version=__version__,
            suppressed=suppressed if args.baseline else None,
            stale_baseline_entries=stale if args.baseline else None)
        print(json.dumps(data, indent=2))
    elif args.format == "json":
        data = result.to_dict()
        if args.baseline:
            data["suppressed"] = suppressed
            data["stale_baseline_entries"] = stale
        print(json.dumps(data, indent=2))
    else:
        if not args.quiet:
            for finding in result.findings:
                print(f"{ICONS[finding.severity]} [{finding.code}] "
                      f"{finding.skill} ({finding.path}): {finding.message}")
            if result.findings:
                print()
        summary = (f"{len(result.skills)} skill(s) audited in {result.root}: "
                   f"{counts['error']} error(s), {counts['warning']} warning(s), "
                   f"{counts['info']} info")
        if args.baseline:
            summary += f" ({suppressed} suppressed by baseline"
            if stale:
                summary += f", {stale} stale baseline entr" \
                           f"{'y' if stale == 1 else 'ies'}"
            summary += ")"
        print(summary)

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    worst = max((SEVERITY_ORDER[f.severity] for f in result.findings), default=-1)
    return 1 if worst >= threshold else 0


if __name__ == "__main__":
    raise SystemExit(main())
