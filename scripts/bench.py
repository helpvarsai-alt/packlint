#!/usr/bin/env python3
"""Benchmark packlint on small, medium, and large synthetic archives.

Records wall time and peak resident memory (RSS) for each command, plus
`unzip -t` on the same archives when it is installed. Peak RSS is measured by
`scripts/measure.c` (compiled on the fly with cc) so the Python parent's memory
does not inflate the child's number. Uses only the Python standard library.

Usage:
    python3 scripts/bench.py
    python3 scripts/bench.py --no-build --bin target/release/packlint
"""

import argparse
import json
import os
import platform
import random
import shutil
import subprocess
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

# name, target uncompressed MiB, file count, RNG seed
ARCHIVES = [
    ("small", 2, 150, 1),
    ("medium", 24, 1200, 2),
    ("large", 128, 5000, 3),
]

# Commands run on each archive. {archive} is replaced with the archive path.
COMMANDS = [
    ("check", ["check", "{archive}", "--preset", "generic", "--format", "json"]),
    ("stats", ["stats", "{archive}", "--json"]),
]

# External tools run on the same archives for comparison, when installed.
# {archive} is replaced with the archive path.
EXTERNAL_COMMANDS = [
    ("unzip -t", ["unzip", "-t", "{archive}"]),
]

MIB = 1024 * 1024


def build_archive(path: Path, target_mib: int, file_count: int, seed: int) -> dict:
    """Create one archive and return its size facts."""
    rng = random.Random(seed)
    target_bytes = target_mib * MIB
    # Mostly incompressible random data, plus some compressible text blocks.
    text_block = (b"packlint benchmark line of repeated text for deflate. " * 64)
    entry_size = max(1, target_bytes // file_count)

    previous_blobs = []
    uncompressed_total = 0
    entries = 0
    duplicate_every = 29  # about 3.5% of files reuse an earlier blob

    with zipfile.ZipFile(
        path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1
    ) as archive:
        manifest = json.dumps({"name": path.stem, "files": file_count}).encode()
        archive.writestr("manifest.json", manifest)
        uncompressed_total += len(manifest)
        for index in range(file_count):
            if index > 0 and index % duplicate_every == 0 and previous_blobs:
                data = previous_blobs[index % len(previous_blobs)]
            elif index % 10 < 3:
                repeats = max(1, entry_size // len(text_block))
                data = (text_block * repeats)[:entry_size]
                if index % 50 == 0:
                    previous_blobs.append(data)
            else:
                data = rng.randbytes(entry_size)
            name = f"assets/{index // 100:04d}/file_{index:05d}.bin"
            info = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data, compresslevel=1)
            uncompressed_total += len(data)
            entries += 1
        for junk in (".DS_Store", "__MACOSX/._manifest.json", "Thumbs.db"):
            info = zipfile.ZipInfo(junk, date_time=(2024, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            junk_data = b"junk" * 8
            archive.writestr(info, junk_data)
            uncompressed_total += len(junk_data)
            entries += 1

    return {
        "archive_bytes": path.stat().st_size,
        "uncompressed_bytes": uncompressed_total,
        "entries": entries + 4,
    }


def build_measure_helper(root: Path, out_dir: Path):
    """Compile scripts/measure.c, a tiny launcher that reports the child's real peak RSS.

    A Python parent already uses ~20 MiB, and on Linux the fork/exec child
    inherits that as its RSS high-water mark. The helper keeps the parent small
    so the numbers belong to the measured tool. Returns None when no C compiler
    is available; the caller then falls back to os.wait4 (with an inflated floor).
    """
    src = root / "scripts" / "measure.c"
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None or not src.is_file():
        return None
    helper = out_dir / "measure"
    if not helper.is_file() or helper.stat().st_mtime < src.stat().st_mtime:
        subprocess.run([cc, "-O2", "-o", str(helper), str(src)], check=True)
    return helper


def run_measured(command: list, helper=None, work_dir: Path = None) -> dict:
    """Run `command` and return wall time, peak RSS, exit code, and stderr."""
    if helper is not None:
        err_path = work_dir / "measure-stderr.txt"
        probe = subprocess.run(
            [str(helper), str(err_path)] + command,
            capture_output=True,
            text=True,
        )
        if probe.returncode != 0:
            raise RuntimeError(f"measure helper failed: {probe.stderr.strip()}")
        wall, rss, code = probe.stdout.split()
        stderr = err_path.read_text(errors="replace") if err_path.exists() else ""
        return {
            "wall_seconds": float(wall),
            "peak_rss_mib": float(rss),
            "exit_code": int(code),
            "stderr": stderr.strip(),
        }
    start = time.perf_counter()
    proc = subprocess.Popen(
        command,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    # os.wait4 gives the rusage of this exact child process.
    _, status, rusage = os.wait4(proc.pid, 0)
    elapsed = time.perf_counter() - start
    proc.returncode = os.waitstatus_to_exitcode(status)
    stderr = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
    if proc.stderr:
        proc.stderr.close()
    return {
        "wall_seconds": elapsed,
        # On Linux ru_maxrss is in KiB; on macOS it is in bytes.
        "peak_rss_mib": rusage.ru_maxrss / 1024.0
        if sys.platform.startswith("linux")
        else rusage.ru_maxrss / (1024.0 * 1024.0),
        "exit_code": proc.returncode,
        "stderr": stderr.strip(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", default="target/release/packlint", help="packlint binary")
    parser.add_argument("--out-dir", default="benchmarks/out", help="generated archives folder")
    parser.add_argument("--results", default="benchmarks/results.md", help="markdown results file")
    parser.add_argument("--json", default="benchmarks/results.json", help="JSON results file")
    parser.add_argument("--no-build", action="store_true", help="skip cargo build --release")
    parser.add_argument("--repeat", type=int, default=1, help="runs per command; reports the median")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    binary = (root / args.bin).resolve()
    if not args.no_build:
        print("Building release binary...", flush=True)
        subprocess.run(
            ["cargo", "build", "--release", "--package", "packlint-cli", "--bin", "packlint"],
            cwd=root,
            check=True,
        )
    if not binary.is_file():
        print(f"error: binary not found at {binary}", file=sys.stderr)
        return 2

    out_dir = (root / args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    helper = build_measure_helper(root, out_dir)
    if helper is None:
        print("note: cc not found; peak RSS uses os.wait4 and includes the Python parent's memory floor", flush=True)
    results = []
    archive_rows = []

    for name, target_mib, file_count, seed in ARCHIVES:
        archive_path = out_dir / f"{name}.zip"
        print(f"Generating {name} archive ({target_mib} MiB, {file_count} files)...", flush=True)
        facts = build_archive(archive_path, target_mib, file_count, seed)
        archive_rows.append((name, facts))
        print(
            f"  {archive_path.name}: {facts['archive_bytes'] / MIB:.1f} MiB compressed, "
            f"{facts['uncompressed_bytes'] / MIB:.1f} MiB uncompressed",
            flush=True,
        )
        runs = [(label, [str(binary)] + template) for label, template in COMMANDS]
        for label, template in EXTERNAL_COMMANDS:
            if shutil.which(template[0]) is None:
                print(f"  skipping {label}: {template[0]} not installed", flush=True)
                continue
            runs.append((label, template))
        for label, template in runs:
            command = [part.format(archive=str(archive_path)) for part in template]
            samples = [run_measured(command, helper=helper, work_dir=out_dir) for _ in range(max(1, args.repeat))]
            walls = sorted(sample["wall_seconds"] for sample in samples)
            rss = sorted(sample["peak_rss_mib"] for sample in samples)
            outcome = {
                "wall_seconds": walls[len(walls) // 2],
                "peak_rss_mib": rss[len(rss) // 2],
                "exit_code": samples[-1]["exit_code"],
                "stderr": samples[-1]["stderr"],
            }
            outcome.update(
                {
                    "archive": name,
                    "command": label,
                    "entries": facts["entries"],
                    "compressed_mib": facts["archive_bytes"] / MIB,
                    "uncompressed_mib": facts["uncompressed_bytes"] / MIB,
                }
            )
            results.append(outcome)
            status = "ok" if outcome["exit_code"] == 0 else f"exit {outcome['exit_code']}"
            print(
                f"  {label:<8} {outcome['wall_seconds']:.3f} s  "
                f"{outcome['peak_rss_mib']:.1f} MiB peak RSS  ({status})",
                flush=True,
            )

    version = subprocess.run(
        [str(binary), "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    uname = platform.uname()
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        "# packlint benchmark results",
        "",
        f"- Generated: {generated}",
        f"- Tool: {version}",
        f"- Machine: {uname.system} {uname.release} {uname.machine}, {os.cpu_count()} logical CPUs",
        "- Commands: `packlint check --preset generic --format json`, `packlint stats --json`, and `unzip -t` (same archives)",
        "- Peak RSS measured by `scripts/measure.c`, a tiny fork/exec launcher (Linux `ru_maxrss`, KiB; macOS bytes)",
        f"- Runs per command: {max(1, args.repeat)}; table shows the median",
        "",
        "| Archive | Compressed (MiB) | Uncompressed (MiB) | Entries | Command | Wall time (s) | Peak RSS (MiB) | Exit |",
        "|---|---:|---:|---:|---|---:|---:|---:|",
    ]
    for row in results:
        lines.append(
            f"| {row['archive']} | {row['compressed_mib']:.1f} | "
            f"{row['uncompressed_mib']:.1f} | {row['entries']} | {row['command']} | "
            f"{row['wall_seconds']:.3f} | {row['peak_rss_mib']:.1f} | {row['exit_code']} |"
        )
    lines.append("")
    markdown = "\n".join(lines)

    results_path = (root / args.results).resolve()
    results_path.parent.mkdir(parents=True, exist_ok=True)
    results_path.write_text(markdown)

    json_path = (root / args.json).resolve()
    json_path.write_text(
        json.dumps(
            {
                "generated": generated,
                "tool": version,
                "machine": f"{uname.system} {uname.release} {uname.machine}",
                "runs": results,
            },
            indent=2,
        )
        + "\n"
    )

    print(f"\nWrote {results_path.relative_to(root)} and {json_path.relative_to(root)}")
    print(markdown)
    return 1 if any(row["exit_code"] != 0 for row in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
