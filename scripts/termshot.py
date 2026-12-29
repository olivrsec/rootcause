#!/usr/bin/env python3
"""Render ANSI-colored text (stdin) into a terminal-style SVG (stdout).

Zero dependencies. Understands only the SGR codes rootcause emits. Used to
generate docs/demo.svg for the README; not part of the shipped tool.

    python3 -m rootcause tests/fixtures/boot2root.txt --color always --min high \
        | python3 scripts/termshot.py > docs/demo.svg
"""
import html
import re
import sys

SGR = re.compile(r"\033\[([0-9;]*)m")
PALETTE = {"1;91": ("#ff5f5f", True), "91": ("#ff6b6b", False), "93": ("#e5c07b", False),
           "94": ("#61afef", False), "90": ("#7f848e", False), "1": ("#ffffff", True)}
FG, LH, CW, PAD, FS = "#d4d4d4", 20, 8.4, 16, 14
TITLE = 34


def runs(line):
    """Yield (text, color, bold) runs for one line, applying SGR codes."""
    color, bold = FG, False
    for i, part in enumerate(SGR.split(line)):
        if i % 2:  # an SGR code
            if part in ("0", ""):
                color, bold = FG, False
            elif part in PALETTE:
                color, bold = PALETTE[part]
        elif part:
            yield part, color, bold


def main():
    lines = sys.stdin.read().rstrip("\n").split("\n")
    width = max((len(SGR.sub("", ln)) for ln in lines), default=40)
    w = int(width * CW + PAD * 2)
    h = int(len(lines) * LH + TITLE + PAD)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" font-family="monospace" font-size="{FS}">',
           f'<rect width="{w}" height="{h}" rx="8" fill="#1e2127"/>',
           f'<rect width="{w}" height="{TITLE}" rx="8" fill="#2c313a"/>',
           f'<rect y="{TITLE-8}" width="{w}" height="8" fill="#2c313a"/>']
    for i, (cx, col) in enumerate([(18, "#ff5f56"), (38, "#ffbd2e"), (58, "#27c93f")]):
        out.append(f'<circle cx="{cx}" cy="17" r="6" fill="{col}"/>')
    out.append(f'<text x="{w//2}" y="22" fill="#9da5b4" text-anchor="middle">rootcause</text>')
    for row, line in enumerate(lines):
        y = TITLE + PAD + row * LH
        x = PAD
        for text, color, bold in runs(line):
            weight = ' font-weight="bold"' if bold else ""
            out.append(f'<text x="{x:.1f}" y="{y}" fill="{color}"{weight} '
                       f'xml:space="preserve">{html.escape(text)}</text>')
            x += len(text) * CW
    out.append("</svg>")
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
