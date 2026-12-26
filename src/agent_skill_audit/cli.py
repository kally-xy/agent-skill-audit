"""Command line interface for agent-skill-audit."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .audit import SEVERITY_ORDER, audit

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
    parser.add_argument("--format", choices=("text", "json"), default="text",
                        help="output format (default: text)")
    parser.add_argument("--fail-on", choices=("error", "warning", "info", "never"),
                        default="error",
                        help="lowest severity that makes the exit code 1 "
                             "(default: error)")
    parser.add_argument("--quiet", action="store_true",
                        help="only print the summary line")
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

    counts = result.counts
    if args.format == "json":
        print(json.dumps(result.to_dict(), indent=2))
    else:
        if not args.quiet:
            for finding in result.findings:
                print(f"{ICONS[finding.severity]} [{finding.code}] "
                      f"{finding.skill} ({finding.path}): {finding.message}")
            if result.findings:
                print()
        print(f"{len(result.skills)} skill(s) audited in {result.root}: "
              f"{counts['error']} error(s), {counts['warning']} warning(s), "
              f"{counts['info']} info")

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    worst = max((SEVERITY_ORDER[f.severity] for f in result.findings), default=-1)
    return 1 if worst >= threshold else 0


if __name__ == "__main__":
    raise SystemExit(main())
