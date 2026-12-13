"""Command line interface: check, filter and lint."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from typing import Iterable, Optional, Sequence

from . import __version__
from .lint import lint_scope
from .scope import ScopeSyntaxError, Verdict, parse_scope_file


def _read_targets(path: Optional[str]) -> Iterable[str]:
    if path in (None, "-"):
        return sys.stdin.read().splitlines()
    with open(path, encoding="utf-8") as handle:
        return handle.read().splitlines()


def _rows(verdicts: Sequence[Verdict]) -> list:
    rows = []
    for v in verdicts:
        why = v.reason
        if v.rule is not None:
            why = f"{v.reason} by line {v.rule.line_no}: {v.rule.kind} {v.rule.pattern}"
        elif v.detail:
            why = f"{v.reason}: {v.detail}"
        rows.append(("IN" if v.in_scope else "OUT", v.target, why))
    return rows


def _print_table(verdicts, out) -> None:
    rows = _rows(verdicts)
    width = max([len(r[1]) for r in rows] + [6])
    for status, target, why in rows:
        out.write(f"{status:<4} {target:<{width}}  {why}\n")


def _print_markdown(verdicts, out) -> None:
    out.write("| Verdict | Target | Why |\n| --- | --- | --- |\n")
    for status, target, why in _rows(verdicts):
        cells = [c.replace("|", "\\|") for c in (target, why)]
        out.write(f"| {status} | `{cells[0]}` | {cells[1]} |\n")


def cmd_check(args, out) -> int:
    scope = parse_scope_file(args.scope)
    verdicts = scope.check_many(_read_targets(args.targets))
    if args.only == "in":
        verdicts = [v for v in verdicts if v.in_scope]
    elif args.only == "out":
        verdicts = [v for v in verdicts if not v.in_scope]
    if args.format == "json":
        json.dump([v.as_dict() for v in verdicts], out, indent=2)
        out.write("\n")
    elif args.format == "csv":
        writer = csv.writer(out)
        writer.writerow(["target", "in_scope", "reason", "rule", "line", "detail"])
        for v in verdicts:
            d = v.as_dict()
            writer.writerow([d["target"], d["in_scope"], d["reason"],
                             d["rule"] or "", d["line"] or "", d["detail"]])
    elif args.format == "md":
        _print_markdown(verdicts, out)
    else:
        _print_table(verdicts, out)
    n_out = sum(1 for v in verdicts if not v.in_scope)
    sys.stderr.write(f"{len(verdicts) - n_out} in scope, {n_out} out of scope\n")
    return 1 if (args.fail_on_out and n_out) else 0


def cmd_filter(args, out) -> int:
    scope = parse_scope_file(args.scope)
    verdicts = scope.check_many(_read_targets(args.targets))
    dropped = 0
    for v in verdicts:
        if v.in_scope:
            out.write(v.target + "\n")
        else:
            dropped += 1
    sys.stderr.write(f"kept {len(verdicts) - dropped}, dropped {dropped} out-of-scope\n")
    return 0


def cmd_lint(args, out) -> int:
    scope = parse_scope_file(args.scope)
    issues = lint_scope(scope)
    for issue in issues:
        out.write(str(issue) + "\n")
    if not issues:
        out.write(f"ok: {len(scope.rules)} rules, no issues\n")
    return 1 if any(i.level == "error" for i in issues) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scopeguard",
        description="Offline, deny-wins scope checker for bug bounty targets. "
                    "Makes no network requests.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="classify every target as IN or OUT, with the reason")
    check.add_argument("scope")
    check.add_argument("targets", nargs="?", help="file with one target per line (default: stdin)")
    check.add_argument("--format", choices=["table", "json", "csv", "md"], default="table")
    check.add_argument("--only", choices=["in", "out"])
    check.add_argument("--fail-on-out", action="store_true",
                       help="exit 1 if any target is out of scope")
    check.set_defaults(func=cmd_check)

    filt = sub.add_parser("filter", help="print only in-scope targets (for use in pipelines)")
    filt.add_argument("scope")
    filt.add_argument("targets", nargs="?")
    filt.set_defaults(func=cmd_filter)

    lint = sub.add_parser("lint", help="flag scope rules that are broader than intended")
    lint.add_argument("scope")
    lint.set_defaults(func=cmd_lint)
    return parser


def main(argv: Optional[Sequence[str]] = None, out=None) -> int:
    out = out or sys.stdout
    args = build_parser().parse_args(argv)
    try:
        return args.func(args, out)
    except ScopeSyntaxError as exc:
        sys.stderr.write(f"scope file error: {exc}\n")
        return 2
    except OSError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
