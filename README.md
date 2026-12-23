# packlint

`packlint` inspects, validates, deduplicates, and selectively repacks ZIP packs
(mod packs, add-on packs, resource packs, dataset archives) with streaming reads.
It does not extract the archive to disk first.

Built in Rust as a Cargo workspace:

- `crates/packlint-core` — streaming inspection, safety and rule checks, BLAKE3
  deduplication, statistics, atomic repair, and text/JSON/SARIF report helpers.
- `crates/packlint-cli` — the `packlint` binary (`clap`).
- `crates/packlint-py` — thin PyO3 bindings: `inspect(path, rules=None)` and
  `repack(src, dst, plan=None)`.

## What it checks

- **Unsafe paths**: `..` components (including trailing-dot or trailing-space
  forms), leading `/`, Windows drive prefixes, UNC prefixes, backslashes, and
  percent-encoded traversal decoded up to two rounds.
- **Suspicious paths** (`suspicious_path`): empty names, `.` or empty path
  segments, Unicode separator and dot confusables, control characters, ANSI
  escapes, zero-width and bidirectional formatting characters, trailing dots or
  spaces, and names longer than 255 bytes.
- **Duplicate and colliding names**: exact duplicate entry names (read from the
  raw central directory, which also works for prefixed and concatenated
  archives), paths that collide after normalization (`path_collision`), and
  paths that differ only by letter case (`case_collision`).
- **Attributes**: symbolic links, hard links, device files, and other special
  entries, plus entries with encrypted flags (`encrypted_entry`).
- **Headers and data**: local header vs. central directory (signature, name,
  method, CRC32), declared vs. actual uncompressed size, and CRC32 mismatches.
- **Size bombs**: per-entry limit, total uncompressed limit, and expansion ratio
  (total declared uncompressed bytes divided by archive file size). Entry data
  is streamed in 64 KiB chunks and stops one byte past the entry limit.
- **Duplicates**: entries with identical content are grouped by BLAKE3, and
  wasted bytes are reported. SHA-256 is optional in the core API.
- **Bloat**: oversized files, empty files, operating-system junk (`.DS_Store`,
  `Thumbs.db`, `desktop.ini`, `__MACOSX/`, `.Spotlight-V100/`, `.Trashes/`), and
  disallowed extensions.
- **Rules**: required files, forbidden globs, media size limits per extension,
  and case-collision checking, driven by presets and/or a rules file.

## Install

Requirements: a current stable Rust toolchain (Cargo). The build needs no
system libraries.

```bash
git clone <this repository> packlint && cd packlint
cargo build --release --workspace
./target/release/packlint --version
```

Or install the binary into `~/.cargo/bin`:

```bash
cargo install --path crates/packlint-cli
packlint --version
```

This project is not published to crates.io or PyPI. `Cargo.lock` is committed.

## Commands

```text
packlint check <archive> [--rules <file>] [--preset <name>] [--format text|json|sarif] [--strict]
packlint stats <archive> [--top <n>] [--json]
packlint repair <archive> --out <output> [--strip-junk] [--dedupe] [--dry-run]
packlint init-rules [--out packlint.toml]
```

### Example 1: validate a pack with a preset

```bash
packlint check demo.zip --preset addon-pack
```

```text
Archive: demo.zip (505 B, 4 entries, 4 files)
Sizes: 66 B uncompressed / 73 B compressed (ratio 0.1x)
Duplicates: 1 group, 12 B wasted
Result: PASS (0 errors, 2 warnings)
Findings:
  warning [junk_file] .DS_Store: hidden operating-system junk file
  warning [duplicate_blob] textures/copy.bin: same content as `textures/a.bin`; 12 bytes wasted (blake3 b22268a35480b7dfc0290c3d419aa1439daa59befbb4ca8ca3424a1c21d39033)
```

Use `--format json` or `--format sarif` for machine-readable output, and
`--strict` to make warnings fail the check (exit code 1). Write a starter rules
file with `packlint init-rules --out packlint.toml`, then pass it with
`--rules packlint.toml`.

### Example 2: show statistics

```bash
packlint stats demo.zip --top 3
```

```text
Archive: demo.zip (505 B, 4 entries, 0 directories)
Sizes: 66 B uncompressed / 73 B compressed (ratio 0.1x)
Files: 4 (0 empty, 1 junk)
Duplicates: 1 group, 1 extra file, 12 B wasted
Largest entries (top 3):
    1.       38 B  manifest.json
    2.       12 B  textures/a.bin
    3.       12 B  textures/copy.bin
Extensions:
  .json          1 file        38 B
  .bin           2 files       24 B
  (none)         1 file         4 B
```

Add `--json` for JSON output.

### Example 3: repair into a new archive

```bash
packlint repair demo.zip --out demo-fixed.zip --strip-junk --dedupe
```

```json
{
  "input": "demo.zip",
  "output": "demo-fixed.zip",
  "dry_run": false,
  "kept": [
    "manifest.json",
    "textures/a.bin"
  ],
  "removed": [
    {
      "path": ".DS_Store",
      "reason": "junk",
      "bytes": 4
    }
  ],
  "deduplicated": [
    {
      "path": "textures/copy.bin",
      "kept_path": "textures/a.bin",
      "blake3": "b22268a35480b7dfc0290c3d419aa1439daa59befbb4ca8ca3424a1c21d39033",
      "bytes": 12
    }
  ],
  "kept_bytes": 50,
  "removed_bytes": 4,
  "deduplicated_bytes": 12
}
```

With `--dedupe`, the first entry in archive order is kept and later copies are
dropped. Add `--dry-run` to print the same manifest and JSON without writing
anything.

## Rules and presets

Rules come from a base preset, then an optional rules file overlays it.

| Preset | Required files | Forbidden globs | Max entry | Max total | Disallowed extensions | Media limits |
|---|---|---|---:|---:|---|---|
| `generic` (default) | none | none | 100 MiB | 2 GiB | none | none |
| `addon-pack` | `manifest.json` | `*.tmp`, `*.bak`, `*.log` | 32 MiB | 1 GiB | `exe`, `dll`, `bat`, `cmd`, `sh`, `lnk` | png 8 MiB; jpg/jpeg 4 MiB; mp3/ogg/wav 16 MiB |
| `dataset` | none | `*.tmp` | 256 MiB | 4 GiB | none | png/jpg/jpeg 32 MiB |

All presets use `case_sensitive_paths = true` and `max_expansion_ratio = 100.0`.

A rules file is TOML (`packlint.toml`), or JSON when its name ends in `.json`.
Every field is optional and overrides the preset:

```toml
# preset = "addon-pack"   # used when --preset is not given on the command line

required_files = ["manifest.json", "textures/**"]
forbidden_globs = ["*.tmp", "*.bak", "__MACOSX/**"]
max_entry_bytes = 33554432
max_total_uncompressed_bytes = 1073741824
max_expansion_ratio = 100.0
case_sensitive_paths = true
disallowed_extensions = ["exe", "sh"]

[media_limits]
png = 8388608
jpg = 4194304
```

- Precedence: a CLI `--preset` wins over `preset` in the rules file; with
  neither, `generic` is used. Unknown presets and unknown fields are errors.
- `media_limits` from the file are merged into the preset map, so the file only
  needs the extensions it changes. Keys are case-insensitive and may include a
  leading dot.
- `required_files` and `forbidden_globs` accept glob patterns. Required matches
  consider files only.
- `case_sensitive_paths = true` reports paths that differ only by letter case,
  because they collide on case-insensitive file systems. Set it to `false` to
  allow such paths.
- A rules file that exists must parse; invalid TOML/JSON, invalid globs, or a
  non-positive `max_expansion_ratio` exit with code 2.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Pass: no error findings. Warnings are allowed unless `--strict`. |
| `1` | Validation or rule errors found (`check`), or warnings under `--strict`. |
| `2` | I/O error, unreadable/corrupt archive, config error, or usage error. |

`stats`, `repair`, and `init-rules` exit `0` on success and `2` on failure.
Entry-level problems inside an openable archive (CRC mismatch, bad local
header, declared size mismatch, read error) are findings and exit `1` from
`check`. An archive whose central directory cannot be read or whose entry data
cannot be read during `repair` exits `2`.

## Sample JSON report

`packlint check demo.zip --preset addon-pack --format json`:

```json
{
  "archive": "demo.zip",
  "archive_bytes": 505,
  "entry_count": 4,
  "file_count": 4,
  "directory_count": 0,
  "total_uncompressed_bytes": 66,
  "total_compressed_bytes": 73,
  "expansion_ratio": 0.1306930693069307,
  "duplicate_groups": [
    {
      "blake3": "b22268a35480b7dfc0290c3d419aa1439daa59befbb4ca8ca3424a1c21d39033",
      "size": 12,
      "paths": [
        "textures/a.bin",
        "textures/copy.bin"
      ],
      "wasted_bytes": 12
    }
  ],
  "wasted_bytes": 12,
  "findings": [
    {
      "kind": "junk_file",
      "severity": "warning",
      "path": ".DS_Store",
      "message": "hidden operating-system junk file"
    },
    {
      "kind": "duplicate_blob",
      "severity": "warning",
      "path": "textures/copy.bin",
      "message": "same content as `textures/a.bin`; 12 bytes wasted (blake3 b22268a35480b7dfc0290c3d419aa1439daa59befbb4ca8ca3424a1c21d39033)"
    }
  ],
  "error_count": 0,
  "warning_count": 2,
  "passed": true
}
```

`passed` is `false` when there are errors, or when `--strict` turns any warning
into a failure. Finding kinds: `path_traversal`, `suspicious_path`,
`path_collision`, `duplicate_entry_name`, `case_collision`, `encrypted_entry`,
`symlink_entry`, `special_file_entry`, `entry_too_large`,
`media_limit_exceeded`, `total_uncompressed_too_large`,
`expansion_ratio_exceeded`, `missing_required_file`, `forbidden_path`,
`disallowed_extension`, `junk_file`, `empty_file`, `duplicate_blob`,
`size_mismatch`, `checksum_mismatch`, `local_header_mismatch`,
`entry_read_error`. `sha256` appears on a duplicate group only when the core
API is called with `InspectOptions { sha256: true }`.

`--format sarif` emits SARIF 2.1.0 with one rule per finding kind present and
one result per finding. Each result points at the archive and carries the entry
path in `locations[0].logicalLocations[0].fullyQualifiedName`. The archive URI
is a percent-encoded relative URI reference, so spaces, `#`, `%`, backslashes,
control characters, and non-ASCII characters are valid in SARIF.

Text reports escape control characters, backslashes, and invisible format
characters in archive paths, entry paths, messages, and extension labels, so an
entry name cannot inject report lines or terminal escape sequences. JSON output
uses standard JSON string escaping. Reports contain only the archive path as it
was given on the command line; no absolute host path is added.

## Repair safety

- The input archive is never opened for writing. When the resolved output path
  equals the input path (including through relative paths or symlinks), the
  command refuses with exit code 2.
- Repair refuses archives with duplicate entry names (the `zip` index cannot
  represent both copies) and archives with traversal paths, instead of copying
  unsafe names or silently dropping data.
- `check`, `stats`, and `repair` reject paths that are not regular files (FIFOs,
  devices, sockets) with exit code 2 before opening them, so a check cannot
  block forever.
- The new archive is written to a temporary file (`NamedTempFile`) in the
  target folder, flushed with `sync_all`, then renamed into place. If copying
  fails, the temporary file is removed and no partial output remains.
- Kept entries keep their names, order, original stored/deflated method, and
  UNIX permission bits. Directories stay directories.
- The command prints a JSON change manifest with `kept`, `removed`, and
  `deduplicated` entries plus byte totals.

## Limits

- `packlint` never extracts archives and does not open nested archives. A ZIP
  inside a ZIP is treated as bytes; its inner entry names are not inspected.
- Archive checks are lexical and based on the ZIP central directory and the
  `zip` crate. Filesystem-specific rules beyond the normalizations above (for
  example NTFS alternate data streams or filesystem-specific Unicode
  normalization forms) are not modelled.
- Path checks use the central directory names. A local header whose name
  disagrees with the central directory is reported as `local_header_mismatch`,
  but the data pass reads entries through the `zip` crate.
- Exact duplicate names are found by a raw central-directory scan. If the
  directory is too corrupt for that scan, packlint falls back to the `zip`
  crate's entries, which hide exact duplicates, and still reports whatever else
  it can read.
- The `zip` crate rejects archives that use an unknown compression method when
  it opens them, so such an archive exits with code 2; individual unsupported
  entries are not reported as findings.
- `check` skips the content pass for encrypted entries and reports
  `encrypted_entry`; encrypted data is never decrypted. AES details are not
  validated.
- `stats` reads every entry completely and has no size cap. Memory stays flat
  (streaming chunks), but time grows with the uncompressed size, so a very
  large bomb takes time proportional to its contents.
- `repair` copies kept entries as-is, including symlinks, special-file names,
  suspicious paths, and encryption flags; it only refuses traversal paths and
  duplicate names. It cannot repair an archive the `zip` crate cannot open.
- The regular-file check happens before opening the archive. A path replaced
  between the check and the open is not defended against.
- Checks are single-threaded. There is no wall-clock timeout per entry; limits
  come from `max_entry_bytes`, `max_total_uncompressed_bytes`, and
  `max_expansion_ratio`.
- Read-only output directory and permission checks in the test suite are Unix
  specific; on Windows those cases are not exercised.

## Benchmarks

`scripts/bench.py` uses only the Python standard library. It builds small,
medium, and large archives (2, 24, and 128 MiB of mixed random and compressible
data with about 3.5% duplicate blobs and a few junk files), runs
`packlint check --preset generic --format json` and `packlint stats --json` on
each, and measures wall time and per-child peak RSS with `os.wait4`.

```bash
python3 scripts/bench.py                 # builds release, regenerates archives, writes results
python3 scripts/bench.py --no-build      # reuse the existing release binary
```

Latest run (Linux 4.19.0-gvisor x86_64, 2 logical CPUs, release build):

| Archive | Compressed (MiB) | Uncompressed (MiB) | Entries | Command | Wall time (s) | Peak RSS (MiB) |
|---|---:|---:|---:|---|---:|---:|
| small | 1.4 | 2.0 | 157 | check | 0.022 | 23.4 |
| small | 1.4 | 2.0 | 157 | stats | 0.022 | 23.4 |
| medium | 16.4 | 23.9 | 1207 | check | 0.214 | 24.9 |
| medium | 16.4 | 23.9 | 1207 | stats | 0.126 | 24.9 |
| large | 87.5 | 123.9 | 5007 | check | 0.740 | 27.9 |
| large | 87.5 | 123.9 | 5007 | stats | 0.491 | 27.9 |

Peak memory grows only slightly with archive size because entry data is
streamed in fixed-size chunks. Generated archives live in `benchmarks/out/`
(ignored by Git). The same data is in `benchmarks/results.md` and
`benchmarks/results.json`.

## Python bindings (optional)

`crates/packlint-py` builds as a PyO3 extension module with maturin:

```bash
python3 -m pip install maturin
cd crates/packlint-py
maturin develop --release      # installs the `packlint` module in the active environment
# or: maturin build --release  # writes a wheel in target/wheels
```

```python
import json
import packlint

report = json.loads(packlint.inspect("pack.zip", "addon-pack"))   # or a rules file path; None = generic
manifest = json.loads(packlint.repack("pack.zip", "fixed.zip", {"strip_junk": True, "dedupe": True}))
packlint.repack("pack.zip", "preview.zip", {"dry_run": True})
```

- `inspect(path, rules=None)` returns the same JSON string as the CLI report.
  `rules` is `None`, a preset name, or a rules file path. Rule errors raise
  `ValueError`; archive and I/O errors raise `RuntimeError`.
- `repack(src, dst, plan=None)` returns the JSON change manifest. `plan` is a
  dict with optional booleans `strip_junk`, `dedupe`, and `dry_run`.
- In this environment `maturin` was not installed, so the module was verified
  by building with Cargo and copying `target/debug/libpacklint.so` to
  `packlint.so` on `PYTHONPATH` (Python 3.12). A smoke test covered `inspect`
  with a preset and a rules file, `repack` with dedupe/strip, dry run, and the
  error paths. Building an installable wheel with maturin remains the next
  step for packaging.

## Development

```bash
cargo build --workspace      # zero warnings
cargo test --workspace       # 76 tests: 32 core + 12 CLI + 32 hostile integration tests
```

The tests build their own ZIP fixtures. `crates/packlint-core/src/test_zip.rs`
writes stored entries with raw headers so tests can create unsafe names,
symlinks, duplicate names, wrong CRCs, wrong sizes, and mismatched local
headers. `tests/hostile/mod.rs` is a shared hostile-archive builder (raw
headers, flags, fake sizes, fixed-Huffman deflate bombs) used by
`crates/packlint-cli/tests/hostile_suite/`; fixtures are generated by code at
run time, so no binary archives are committed. See [REDTEAM.md](REDTEAM.md) for
the attacks, the bugs found, and the tests that cover them. Supported by
fixture tests:

- valid pack passing `addon-pack`
- zip-slip paths (`../`, `/abs`, drive prefix, backslash, UNC)
- case collisions (and disabling the check with `case_sensitive_paths = false`)
- duplicate blobs, duplicate entry names, wasted bytes, and `--strict`
- missing required `manifest.json` under `addon-pack`
- oversized entry under `max_entry_bytes`
- atomic repair: input bytes unchanged, no temp files left, dry-run writes
  nothing, same-path output refused, failed copy cleans up the temp file
- hostile archives: zip-slip variants, homoglyphs, encoded names, path
  collisions, encrypted and special entries, duplicate names and blobs,
  corrupt or truncated files, prefixed and concatenated archives, zip bombs,
  lying sizes, broken configs, bad arguments, exit codes, report validity and
  escaping, and repair safety against FIFOs and read-only folders

## License

MIT. See [LICENSE](LICENSE).
