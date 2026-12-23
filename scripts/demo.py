#!/usr/bin/env python3
"""Build demo.zip and broken.zip: two small packs with real problems.

Usage:
    python3 scripts/demo.py [output-dir]

demo.zip is an addon pack with fixable problems (junk, a duplicate blob, a
case collision, a symlink entry, a disallowed file, an empty file).
broken.zip is hostile: a zip-slip path, a wrong CRC32, and a small zip bomb.
The archives are written with raw ZIP headers so they can hold entries that a
normal zip tool would not produce by accident.
"""

import struct
import sys
import zlib
from pathlib import Path

MANIFEST = b'{"name": "demo-pack", "version": "1.0.0", "files": 8}\n'
HERO = bytes((i * 37 + 11) % 256 for i in range(4096))
LOGO_A = bytes((i * 13 + 7) % 256 for i in range(1024))
LOGO_B = bytes((i * 53 + 3) % 256 for i in range(1024))


def raw_deflate(data: bytes) -> bytes:
    compressor = zlib.compressobj(6, zlib.DEFLATED, -15)
    return compressor.compress(data) + compressor.flush()


class Entry:
    def __init__(self, name, data, method=8, crc=None, unix_mode=0o100644, external=None):
        self.name = name.encode("utf-8")
        self.data = data
        self.method = method
        self.crc = zlib.crc32(data) & 0xFFFFFFFF if crc is None else crc
        self.unix_mode = unix_mode
        self.external = external


def build(entries):
    out = bytearray()
    central = bytearray()
    for entry in entries:
        offset = len(out)
        body = entry.data if entry.method == 0 else raw_deflate(entry.data)
        local = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0, entry.method, 0, 0x0021,
            entry.crc, len(body), len(entry.data), len(entry.name), 0,
        )
        out += local + entry.name + body
        external = entry.external if entry.external is not None else (entry.unix_mode << 16)
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, (3 << 8) | 20, 20, 0, entry.method, 0, 0x0021,
            entry.crc, len(body), len(entry.data), len(entry.name),
            0, 0, 0, 0, external, offset,
        ) + entry.name
    cd_offset = len(out)
    out += central
    out += struct.pack(
        "<IHHHHIIH",
        0x06054B50, 0, 0, len(entries), len(entries), len(central), cd_offset, 0,
    )
    return bytes(out)


def main():
    out_dir = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    demo_entries = [
        Entry("manifest.json", MANIFEST),
        Entry("textures/hero.png", HERO),
        Entry("textures/hero_copy.png", HERO),                  # duplicate blob
        Entry("textures/Logo.png", LOGO_A),
        Entry("textures/logo.png", LOGO_B),                     # case collision
        Entry("textures/link.png", b"hero.png",                 # symlink entry
              method=0, unix_mode=0o120777, external=0o120777 << 16),
        Entry("tools/setup.exe", b"MZ fake installer", method=0),         # disallowed under addon-pack
        Entry("notes/empty.txt", b""),                          # empty file
        Entry(".DS_Store", b"junk" * 8, method=0),              # OS junk
    ]
    broken_entries = [
        Entry("manifest.json", MANIFEST),
        Entry("../evil.txt", b"escape the archive folder\n", method=0),   # zip slip
        Entry("data/config.json", b'{"debug": true}\n', crc=0xDEADBEEF),  # bad CRC32
        Entry("payload.bin", b"\0" * (4 * 1024 * 1024)),                  # zip bomb (deflates to ~4 KiB)
    ]
    for name, entries in (("demo.zip", demo_entries), ("broken.zip", broken_entries)):
        blob = build(entries)
        target = out_dir / name
        target.write_bytes(blob)
        print(f"Wrote {target} ({len(entries)} entries, {len(blob)} bytes)")


if __name__ == "__main__":
    main()
