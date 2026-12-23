#!/usr/bin/env python3
"""Render a plain terminal transcript as an SVG terminal window.

Usage:
    python3 scripts/render_terminal_svg.py docs/demo.txt docs/demo.svg

The transcript is real command output; this script only wraps long lines and
colors them. No escape sequences are interpreted, so the SVG never copies raw
terminal control codes.
"""

import sys
import xml.sax.saxutils as saxutils
from pathlib import Path

COLUMNS = 110
FONT = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', monospace"
LINE_H = 20
FONT_SIZE = 13
PAD_X = 24
TOP = 58
WIDTH = 960


def wrap(line: str, width: int = COLUMNS):
    if len(line) <= width:
        return [line]
    parts = []
    first = True
    while line:
        limit = width if first else width - 4
        chunk, line = line[:limit], line[limit:]
        parts.append(chunk if first else "    " + chunk)
        first = False
    return parts


def color_for(line: str) -> str:
    # packlint text output is plain (no ANSI colors); only the shell prompt is
    # colored, so the SVG never suggests colors the tool does not print.
    if line.startswith("$ "):
        return "#7ee787"
    return "#c9d1d9"


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    src = Path(sys.argv[1])
    dst = Path(sys.argv[2])
    raw = src.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")
    lines = []
    for line in raw.split("\n"):
        if line == "":
            lines.append("")
        else:
            lines.extend(wrap(line))

    height = TOP + len(lines) * LINE_H + 18
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
        f'viewBox="0 0 {WIDTH} {height}" role="img" aria-label="Terminal demo of packlint">',
        "<title>packlint terminal demo</title>",
        f'<rect width="{WIDTH}" height="{height}" rx="10" fill="#0d1117" stroke="#30363d"/>',
        f'<path d="M0 10a10 10 0 0 1 10-10h{WIDTH - 20}a10 10 0 0 1 10 10v26H0z" fill="#161b22"/>',
        '<circle cx="20" cy="18" r="6" fill="#ff5f56"/>',
        '<circle cx="40" cy="18" r="6" fill="#ffbd2e"/>',
        '<circle cx="60" cy="18" r="6" fill="#27c93f"/>',
        f'<text x="{WIDTH // 2}" y="23" text-anchor="middle" font-family="{FONT}" '
        'font-size="12" fill="#8b949e">packlint demo</text>',
    ]
    for index, line in enumerate(lines):
        y = TOP + index * LINE_H
        text = saxutils.escape(line)
        out.append(
            f'<text x="{PAD_X}" y="{y}" font-family="{FONT}" font-size="{FONT_SIZE}" '
            f'fill="{color_for(line)}" xml:space="preserve">{text}</text>'
        )
    out.append("</svg>")
    dst.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"Wrote {dst} ({len(lines)} lines, {WIDTH}x{height})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
