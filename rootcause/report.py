"""Render findings for a terminal, as JSON, or as a Markdown writeup section."""
from __future__ import annotations

import sys

from .model import Finding

_COLORS = {"critical": "\033[1;91m", "high": "\033[91m", "medium": "\033[93m",
           "low": "\033[94m", "info": "\033[90m"}
_RESET = "\033[0m"
_BOLD = "\033[1m"


def _use_color(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty()


def terminal(findings: list[Finding], stream=None, color=None) -> str:
    stream = stream or sys.stdout
    if color is None:
        color = _use_color(stream)

    def c(text, col):
        return f"{col}{text}{_RESET}" if color else text

    lines = []
    if not findings:
        return "No privilege-escalation paths found in the evidence provided.\n"
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = "  ".join(f"{counts[s]} {s}" for s in
                        ["critical", "high", "medium", "low", "info"] if s in counts)
    lines.append(c(f"rootcause: {len(findings)} findings", _BOLD) + f"   ({summary})")
    lines.append("")
    for i, f in enumerate(findings, 1):
        tag = c(f"[{f.severity.upper()}]", _COLORS[f.severity])
        lines.append(f"{i}. {tag} {c(f.title, _BOLD)}  ({f.confidence})")
        lines.append(f"   {f.summary}")
        for note in f.notes:
            lines.append(f"   ! {note}")
        for cmd in f.commands:
            for j, cl in enumerate(cmd.splitlines()):
                lines.append(f"      {'$ ' if j == 0 else '  '}{cl}")
        for ref in f.refs:
            lines.append(f"   see {ref}")
        lines.append("")
    return "\n".join(lines) + "\n"


def to_json(findings: list[Finding]) -> str:
    import json  # lazy: only -f json should pay the import cost at startup

    return json.dumps([f.as_dict() for f in findings], indent=2) + "\n"


def markdown(findings: list[Finding]) -> str:
    out = ["## Privilege escalation", ""]
    if not findings:
        out.append("_No escalation paths found in the collected evidence._")
        return "\n".join(out) + "\n"

    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    breakdown = ", ".join(f"{counts[s]} {s}" for s in
                          ["critical", "high", "medium", "low", "info"] if s in counts)
    noun = "finding" if len(findings) == 1 else "findings"
    out.append(f"**{len(findings)} {noun} — {breakdown}**")
    out.append("")

    # an at-a-glance index when there's more than one path to triage
    if len(findings) > 1:
        out.append("| # | Severity | Finding | Confidence |")
        out.append("|---|----------|---------|------------|")
        for i, f in enumerate(findings, 1):
            out.append(f"| {i} | {f.severity.upper()} | {_cell(f.title)} | {f.confidence} |")
        out.append("")

    for i, f in enumerate(findings, 1):
        out.append(f"### {i}. {f.title}")
        out.append(f"**{f.severity.upper()}** · confidence: {f.confidence}")
        out.append("")
        out.append(f.summary)
        for note in f.notes:
            out.append(f"> {note}")
        if f.commands:
            out.append("")
            out.append("```sh")
            out += f.commands
            out.append("```")
        if f.refs:
            out.append("")
            out.append("References:")
            for ref in f.refs:
                out.append(f"- {ref}")
        out.append("")
    return "\n".join(out) + "\n"


def _cell(text: str) -> str:
    """Escape a pipe so a title can't break the markdown table."""
    return text.replace("|", "\\|")


def render(findings: list[Finding], fmt: str, stream=None, color=None) -> str:
    if fmt == "json":
        return to_json(findings)
    if fmt in ("md", "markdown"):
        return markdown(findings)
    return terminal(findings, stream, color)
