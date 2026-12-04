"""The README logo (docs/logo.png): the pixel letters of S1, red on a transparent field.

Draws LOGO_ART of kerberos/ui/logo.py: every half block is one square pixel of the
mark, so the PNG matches what the terminal shows. Standard library only. Development
tool; KERBEROS does not use it.

    python3 tools/logo.py
"""

from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src")]

from kerberos.ui.logo import LOGO_ART  # noqa: E402

RED = (229, 56, 59, 255)
CLEAR = (0, 0, 0, 0)
SCALE = 40  # screen pixels per half block: sharp at full README width
PAD = 0  # half blocks of empty field around the mark: none, the mark spans the page
HALVES = {"▀": (1, 0), "▄": (0, 1), "█": (1, 1)}


def pixels() -> list[list[bool]]:
    """The mark as rows of booleans, two rows per line of LOGO_ART."""
    width = max(len(line) for line in LOGO_ART)
    rows: list[list[bool]] = []
    for line in LOGO_ART:
        top, bottom = [], []
        for char in line.ljust(width):
            upper, lower = HALVES.get(char, (0, 0))
            top.append(bool(upper))
            bottom.append(bool(lower))
        rows += [top, bottom]
    return rows


def chunk(kind: bytes, data: bytes) -> bytes:
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))


def png(grid: list[list[bool]]) -> bytes:
    width = (len(grid[0]) + 2 * PAD) * SCALE
    height = (len(grid) + 2 * PAD) * SCALE
    blank = [False] * len(grid[0])
    padded = [blank] * PAD + grid + [blank] * PAD
    raw = bytearray()
    for row in padded:
        line = bytearray()
        for on in [False] * PAD + row + [False] * PAD:
            line += bytes(RED if on else CLEAR) * SCALE
        for _ in range(SCALE):
            raw += b"\x00" + line
    header = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )


def main() -> None:
    path = ROOT / "docs" / "logo.png"
    path.write_bytes(png(pixels()))
    print(path.relative_to(ROOT))


if __name__ == "__main__":
    main()
