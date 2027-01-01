"""Command-line entry point for rootcause."""
from __future__ import annotations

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


# The parser is written by hand because building an argparse.ArgumentParser took far
# longer than the analysis itself. It follows argparse's rules for what it accepts.
_CHOICES = {
    "--format": ("text", "json", "md"),
    "--section": tuple(sorted(SINGLE_PARSERS)),
    "--min": ("critical", "high", "medium", "low", "info"),
    "--color": ("auto", "always", "never"),
}
_SHORT = {"-f": "--format", "-h": "--help", "-V": "--version"}
_LONG = ("--help", *_CHOICES, "--version")


def _usage() -> str:
    c = {name: "{" + ",".join(vals) + "}" for name, vals in _CHOICES.items()}
    return f"""\
usage: rootcause [-h] [-f {c["--format"]}]
                 [--section {c["--section"]}]
                 [--min {c["--min"]}]
                 [--color {c["--color"]}] [-V]
                 [file]
"""


def _help() -> str:
    c = {name: "{" + ",".join(vals) + "}" for name, vals in _CHOICES.items()}
    return f"""{_usage()}
Offline Linux privilege-escalation analyzer. Feed it the output of collect.sh
(or a single command via --section) and it prints ranked, explained paths to
root. It never runs anything or touches the network.

positional arguments:
  file                  collected bundle (default: stdin)

options:
  -h, --help            show this help message and exit
  -f, --format {c["--format"]}
  --section {c["--section"]}
                        treat the whole input as one section's raw output
                        (e.g. --section sudo)
  --min {c["--min"]}
                        hide findings below this severity
  --color {c["--color"]}
                        colorize the terminal report (default: auto = only on
                        a tty)
  -V, --version         show program's version number and exit
"""


def _error(msg: str) -> None:  # always raises SystemExit
    sys.stderr.write(f"{_usage()}rootcause: error: {msg}\n")
    raise SystemExit(2)


def _split_option(arg: str) -> tuple[str | None, str | None]:
    """Split one dash argument into (long option name, attached value).

    The name is None when the option is unknown; the value is None when not attached.
    """
    name, eq, value = arg.partition("=")
    attached = value if eq else None
    if name in _SHORT:
        return _SHORT[name], attached
    if not arg.startswith("--"):
        # -fjson; anything after -h or -V is ignored, since those exit straight away
        long = _SHORT.get(arg[:2])
        return long, arg[2:] if long in _CHOICES else None
    if name in _LONG:
        return name, attached
    hits = [o for o in _LONG if o.startswith(name)]  # unique prefixes, e.g. --sec sudo
    if len(hits) > 1:
        _error(f"ambiguous option: {arg} could match {', '.join(hits)}")
    return (hits[0] if hits else None), attached


def _parse_args(argv: list[str]) -> tuple[str | None, dict[str, str | None]]:
    """Return (file, options keyed by long name). Exits on --help, --version or bad usage."""
    opts = {"--format": "text", "--section": None, "--min": "info", "--color": "auto"}
    file = None
    unknown: list[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        i += 1
        if arg == "--":  # everything after it is positional
            rest = argv[i:]
            if file is None and rest:
                file = rest.pop(0)
            unknown += rest
            break
        if arg == "-" or not arg.startswith("-"):
            if file is None:
                file = arg
            else:
                unknown.append(arg)
            continue
        name, value = _split_option(arg)
        if name is None:
            unknown.append(arg)
            continue
        label = {"--format": "-f/--format", "--help": "-h/--help",
                 "--version": "-V/--version"}.get(name, name)
        if name not in _CHOICES:
            if value is not None:
                _error(f"argument {label}: ignored explicit argument {value!r}")
            sys.stdout.write(_help() if name == "--help" else f"rootcause {__version__}\n")
            raise SystemExit(0)
        if value is None:
            if i == len(argv) or (argv[i].startswith("-") and argv[i] != "-"):
                _error(f"argument {label}: expected one argument")
            value = argv[i]
            i += 1
        if value not in _CHOICES[name]:
            _error(f"argument {label}: invalid choice: {value!r} "
                   f"(choose from {', '.join(map(repr, _CHOICES[name]))})")
        opts[name] = value
    # reported last, so `--bogus --help` still prints the help
    if unknown:
        _error(f"unrecognized arguments: {' '.join(unknown)}")
    return file, opts


def main(argv: list[str] | None = None) -> int:
    file, opts = _parse_args(sys.argv[1:] if argv is None else argv)

    text = _read(file)
    if opts["--section"]:
        ev = build_evidence({opts["--section"]: text})
    else:
        sections = split_bundle(text)
        if not sections:
            _error("no 'ROOTCAUSE SECTION' markers found. Pipe collect.sh output, "
                   "or use --section NAME for a single command's output.")
        ev = build_evidence(sections)

    findings = analyze(ev)
    order = ["critical", "high", "medium", "low", "info"]
    cutoff = order.index(opts["--min"])
    findings = [f for f in findings if order.index(f.severity) <= cutoff]

    color = {"always": True, "never": False, "auto": None}[opts["--color"]]
    sys.stdout.write(render(findings, opts["--format"], color=color))
    # exit 1 when there is at least one firm critical/high path, so scripts can branch
    return 1 if any(f.severity in ("critical", "high") and f.confidence == "firm"
                    for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
