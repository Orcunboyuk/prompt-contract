"""CLI entrypoint for prompt-contract."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .auditor import audit_instruction_file, discover_instruction_files, render_markdown_report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="prompt-contract",
        description="Contract testing & security gate for SKILL.md, AGENTS.md, CLAUDE.md, and rule files.",
    )
    parser.add_argument("paths", nargs="+", help="Files or directories to scan")
    parser.add_argument("--version", action="version", version=f"prompt-contract {__version__}")
    parser.add_argument("--max-tokens", type=int, default=4000)
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown")
    parser.add_argument("--fail-on-error", action="store_true")
    args = parser.parse_args(argv)

    files: List[Path] = []
    for raw in args.paths:
        p = Path(raw)
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            files.extend(discover_instruction_files(p))
        else:
            print(f"Path not found: {p}", file=sys.stderr)
            return 2

    reports = [audit_instruction_file(f, max_tokens=args.max_tokens) for f in files]
    if args.format == "json":
        print(json.dumps(reports, indent=2))
    else:
        print(render_markdown_report(reports), end="")
        for r in reports:
            for issue in r["issues"]:
                loc = f":{issue['line']}" if issue["line"] else ""
                print(f"  [{issue['severity'].upper()}] {issue['file']}{loc} ({issue['rule']}) {issue['message']}")

    if args.fail_on_error:
        has_error = any(i["severity"] == "error" for r in reports for i in r["issues"])
        return 1 if has_error else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
