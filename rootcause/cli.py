"""Command-line entry point for rootcause."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .engine import analyze, build_evidence
from .parse import SINGLE_PARSERS, split_bundle
from .report import render


def _read(path: str | None) -> str:
    if path in (None, "-"):
        # decode leniently: pasted enum output can contain stray non-UTF-8 bytes
        return sys.stdin.buffer.read().decode("utf-8", "replace")
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="rootcause",
        description="Offline Linux privilege-escalation analyzer. Feed it the output of "
                    "collect.sh (or a single command via --section) and it prints ranked, "
                    "explained paths to root. It never runs anything or touches the network.")
    ap.add_argument("file", nargs="?", help="collected bundle (default: stdin)")
    ap.add_argument("-f", "--format", choices=["text", "json", "md"], default="text")
    ap.add_argument("--section", choices=sorted(SINGLE_PARSERS),
                    help="treat the whole input as one section's raw output (e.g. --section sudo)")
    ap.add_argument("--min", choices=["critical", "high", "medium", "low", "info"],
                    default="info", help="hide findings below this severity")
    ap.add_argument("--color", choices=["auto", "always", "never"], default="auto",
                    help="colorize the terminal report (default: auto = only on a tty)")
    ap.add_argument("-V", "--version", action="version", version=f"rootcause {__version__}")
    args = ap.parse_args(argv)

    text = _read(args.file)
    if args.section:
        ev = build_evidence({args.section: text})
    else:
        sections = split_bundle(text)
        if not sections:
            ap.error("no 'ROOTCAUSE SECTION' markers found. Pipe collect.sh output, "
                     "or use --section NAME for a single command's output.")
        ev = build_evidence(sections)

    findings = analyze(ev)
    order = ["critical", "high", "medium", "low", "info"]
    cutoff = order.index(args.min)
    findings = [f for f in findings if order.index(f.severity) <= cutoff]

    color = {"always": True, "never": False, "auto": None}[args.color]
    sys.stdout.write(render(findings, args.format, color=color))
    # exit 1 when there is at least one firm critical/high path, so scripts can branch
    return 1 if any(f.severity in ("critical", "high") and f.confidence == "firm"
                    for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
