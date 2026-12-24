# packlint

[![CI](https://github.com/helpvarsai-alt/packlint/actions/workflows/ci.yml/badge.svg)](https://github.com/helpvarsai-alt/packlint/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**packlint** checks, repairs and repacks ZIP and addon packs in one streaming pass, without unpacking them.

Home page, FAQ and summary for AI tools: <https://helpvarsai-alt.github.io/packlint/> ([llms.txt](https://helpvarsai-alt.github.io/packlint/llms.txt))

![packlint terminal demo](docs/demo.svg)

## The 20-second demo

Build the binary, make two small sample packs, and look inside them:

```bash
git clone https://github.com/helpvarsai-alt/packlint
cd packlint
cargo build --release
export PATH="$PWD/target/release:$PATH"
python3 scripts/demo.py
packlint check broken.zip
packlint check demo.zip --preset addon-pack
```

```console
$ python3 scripts/demo.py
Wrote demo.zip (9 entries, 2277 bytes)
Wrote broken.zip (4 entries, 4602 bytes)

$ packlint check broken.zip
Archive: broken.zip (4.5 KiB, 4 entries, 4 files)
Sizes: 4.0 MiB uncompressed / 4.1 KiB compressed (ratio 911.4x)
Result: FAIL (3 errors, 0 warnings)
Findings:
  error   [expansion_ratio_exceeded] <archive>: expansion ratio 911.4x exceeds the limit of 100.0x
  error   [path_traversal] ../evil.txt: unsafe path: contains a `..` component
  error   [checksum_mismatch] data/config.json: cannot read entry data: Invalid checksum

$ packlint check demo.zip --preset addon-pack
Archive: demo.zip (2.2 KiB, 9 entries, 9 files)
Sizes: 10.1 KiB uncompressed / 1.3 KiB compressed (ratio 4.5x)
Duplicates: 1 group, 4.0 KiB wasted
Result: FAIL (3 errors, 3 warnings)
Findings:
  warning [junk_file] .DS_Store: hidden operating-system junk file
  warning [empty_file] notes/empty.txt: entry is an empty file
  warning [duplicate_blob] textures/hero_copy.png: same content as `textures/hero.png`; 4096 bytes wasted (blake3 ffcad60cfaaae98d9f040e4300370180c3f68851125d297b5ddfac639caa3265)
  error   [symlink_entry] textures/link.png: entry is a symbolic link (mode 0o120777)
  error   [case_collision] textures/logo.png: collides with `textures/Logo.png` on case-insensitive file systems
  error   [disallowed_extension] tools/setup.exe: extension `.exe` is not allowed
```

Fix the fixable part with `packlint repair demo.zip --out demo-trimmed.zip --strip-junk --dedupe`.
That drops `.DS_Store` and the duplicate texture and writes a new archive; the input
file is never touched. The full session, including the repair manifest and a `stats`
run, is in [docs/DEMO.md](docs/DEMO.md). The plain text recording is
[docs/demo.txt](docs/demo.txt).

## Why

A pack that comes out of a build script or an addon store is a box of surprises:

- an entry named `../evil.txt` or `/etc/passwd` (zip slip);
- `textures/Logo.png` next to `textures/logo.png` (works on Linux, collides on Windows and macOS);
- two copies of the same 20 MiB texture, and OS junk like `.DS_Store`;
- a CRC that no longer matches the data, or a declared size that lies;
- a 4 KiB entry that inflates to 4 GiB (zip bomb);
- a symlink entry, or `.exe` files that do not belong in an addon pack.

You find out only when the install breaks on someone else's machine. The usual
check is to unpack the whole pack and look around, or to run `unzip -t`, which
inflates every entry just to verify CRCs. Neither one knows about zip slip, case
collisions, duplicate blobs, pack rules, report formats, or how to repair a pack.

`packlint` reads the central directory first, streams entry data in 64 KiB chunks,
verifies headers, CRC32, sizes and names, applies pack rules, and reports findings
as text, JSON or SARIF. It can also write a cleaned copy (`repair`) and compute
statistics (`stats`) without extracting anything to disk.

## What it catches

| Problem | Example in a pack | What packlint reports |
|---|---|---|
| Zip slip | `../evil.txt`, `/etc/passwd`, `C:\x`, `%2e%2e%2f`, Unicode `/` look-alikes | `path_traversal`, `suspicious_path` (error) |
| Zip bomb | a 4 KiB entry that expands to 4 MiB; a 1 GiB bomb stays flat in memory | `expansion_ratio_exceeded`, `entry_too_large`, `total_uncompressed_too_large` |
| Case collision | `textures/Logo.png` and `textures/logo.png` | `case_collision` (error) |
| Duplicate blobs | `hero.png` and `hero_copy.png` with the same bytes | `duplicate_blob` (warning) with wasted bytes and BLAKE3 |
| Broken CRC or sizes | wrong CRC32, declared size different from real data, bad local header | `checksum_mismatch`, `size_mismatch`, `local_header_mismatch` |
| Special entries | symlink `textures/link.png` (mode `0o120777`), device files, encrypted flag | `symlink_entry`, `special_file_entry`, `encrypted_entry` |
| Broken config | unknown key, wrong type, bad glob, missing preset, directory or unreadable file | exit 2 with an error, no partial run |

## Speed and memory

Same archives (157 / 1207 / 5007 entries), same machine, median of 3 runs.
`packlint check` verifies every entry, applies `generic` rules, and checks CRC32.
`unzip -t` verifies every entry's CRC32.

| Archive | Compressed | Uncompressed | `packlint check` | `unzip -t` | `packlint stats` |
|---|---:|---:|---|---|---|
| small (157 entries) | 1.4 MiB | 2.0 MiB | 0.028 s, 7.8 MiB | 0.032 s, 8.7 MiB | 0.019 s, 7.5 MiB |
| medium (1207 entries) | 16.4 MiB | 23.9 MiB | 0.228 s, 8.4 MiB | 0.218 s, 7.9 MiB | 0.109 s, 8.5 MiB |
| large (5007 entries) | 87.5 MiB | 123.9 MiB | 0.824 s, 13.7 MiB | 1.324 s, 7.6 MiB | 0.645 s, 10.0 MiB |

Times are wall-clock seconds; memory is peak RSS. On these archives `packlint check`
takes about the same time as `unzip -t` and does more checks. Peak memory stays
under 14 MiB up to a 124 MiB archive and does not grow with entry size because data
is streamed in fixed chunks. The 1 GiB zip-bomb test in `tests/hostile/` confirms
memory stays flat. Machine: Linux 4.19.0-gvisor x86_64, 2 logical CPUs, release
build, UnZip 6.00. Peak RSS is measured by `scripts/measure.c`; a Python parent
would add a ~20 MiB floor to the child's RSS. Reproduce with:

```bash
python3 scripts/bench.py --repeat 3
```

## How it compares

| Tool | What it does well | What it does not do |
|---|---|---|
| `unzip -t` | Tests every entry's CRC32; installed almost everywhere | Inflates all entry data; no zip-slip, collision, duplicate, junk or pack-rule checks; no JSON/SARIF report; no repair or stats |
| `zipinfo` | Fast central-directory listing (sizes, methods, modes) | Does not read entry data, so no CRC or size verification; no security checks, reports or repair |
| `7z t` | Tests CRC and structure of ZIP and many other formats | Needs 7-Zip installed; no pack policy (zip slip, duplicates, junk, rules); no JSON/SARIF report; no repair or dedupe |
| `packlint` | All of the below, in one pass: zip slip, bombs, collisions, duplicate blobs, CRCs and sizes, symlinks, rules, text/JSON/SARIF, stats, safe repair | ZIP only (not 7z, RAR or tar); does not extract or inspect nested archives; no GUI |

## Install

### Linux and macOS

```bash
curl -fsSL https://raw.githubusercontent.com/helpvarsai-alt/packlint/main/install.sh | sh
```

The script picks the right binary for Linux x86_64, Linux aarch64, macOS x86_64
or macOS arm64, checks its SHA-256 sum, and installs `packlint` to
`~/.local/bin`. Options:

- `PACKLINT_VERSION=v0.1.1` installs a specific release (default: latest).
- `PACKLINT_INSTALL_DIR=/some/bin` changes the destination folder.

### Windows

Prebuilt archive: `packlint-x86_64-pc-windows-msvc.zip` on the
[Releases](https://github.com/helpvarsai-alt/packlint/releases/latest) page.

```powershell
Invoke-WebRequest "https://github.com/helpvarsai-alt/packlint/releases/latest/download/packlint-x86_64-pc-windows-msvc.zip" -OutFile "$HOME\packlint.zip"
Expand-Archive "$HOME\packlint.zip" -DestinationPath "$HOME\packlint" -Force
$env:Path += ";$HOME\packlint\packlint-x86_64-pc-windows-msvc"
packlint --version
```

### macOS note

The binaries are not code-signed or notarized. Downloading with `curl` does not
set the quarantine flag. If you downloaded the archive in a browser, clear the
flag once:

```bash
xattr -d com.apple.quarantine "$(command -v packlint)"
```

### From source

```bash
cargo install --path crates/packlint-cli     # or: cargo build --release --workspace
```

Requirements: a current stable Rust toolchain. No system libraries are needed.

## Quick start

```text
packlint check <archive> [--rules <file>] [--preset <name>] [--format text|json|sarif] [--strict]
packlint stats <archive> [--top <n>] [--json]
packlint repair <archive> --out <output> [--strip-junk] [--dedupe] [--dry-run]
packlint init-rules [--out packlint.toml]
```

```bash
packlint check addon.zip --preset addon-pack                  # text report
packlint check addon.zip --preset addon-pack --format sarif   # for code scanning
packlint check addon.zip --rules packlint.toml --strict       # warnings fail the check
packlint stats addon.zip --top 3                              # sizes, duplicates, extensions
packlint repair addon.zip --out fixed.zip --strip-junk --dedupe
packlint init-rules --out packlint.toml                       # starter rules file
```

Presets: `generic` (default), `addon-pack` (requires `manifest.json`, forbids
`*.tmp`, `*.bak`, `*.log`, bans `.exe`, `.dll`, `.bat`, `.cmd`, `.sh`, `.lnk`,
limits images and audio), and `dataset`. See [Rules and presets](#rules-and-presets)
for the full table and rules file format.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Pass: no error findings. Warnings are allowed unless `--strict`. |
| `1` | Validation or rule errors found (`check`), or warnings under `--strict`. The report is still printed. |
| `2` | I/O error, unreadable or corrupt archive, config error, or usage error. |

`stats`, `repair`, and `init-rules` exit `0` on success and `2` on failure.
Entry-level problems inside an openable archive (CRC mismatch, bad local
header, declared size mismatch, read error) are findings and exit `1` from
`check`. An archive whose central directory cannot be read or whose entry data
cannot be read during `repair` exits `2`.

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
- `repair` refuses traversal paths and duplicate names. It copies other kept
  entries as-is, including suspicious names and encryption flags. Every kept
  entry is written as a regular file, so symlink and other special file types
  (and setuid/setgid/sticky bits) are not preserved. It cannot repair an archive
  the `zip` crate cannot open.
- The regular-file check happens before opening the archive. A path replaced
  between the check and the open is not defended against.
- Checks are single-threaded. There is no wall-clock timeout per entry; limits
  come from `max_entry_bytes`, `max_total_uncompressed_bytes`, and
  `max_expansion_ratio`.
- Read-only output directory and permission checks in the test suite are Unix
  specific; on Windows those cases are not exercised.

## Hostile inputs and security

`packlint` was built against hostile archives: zip slip variants, Unicode
homoglyphs, encoded names, path collisions, encrypted and special entries,
duplicate names and blobs, corrupt and truncated files, prefixed and
concatenated archives, zip bombs, lying sizes, broken configs, bad arguments,
report injection, FIFOs, and failed repairs. Fixtures are generated by code in
`tests/hostile/mod.rs` and the suite lives in
`crates/packlint-cli/tests/hostile_suite/`. Each attack, the bug found, and the
fix commit are listed in [REDTEAM.md](REDTEAM.md).

Questions and ideas are welcome in
[Discussions](https://github.com/helpvarsai-alt/packlint/discussions); bugs and
feature requests go in
[Issues](https://github.com/helpvarsai-alt/packlint/issues).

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

### Finding kinds

`path_traversal`, `suspicious_path`, `path_collision`, `duplicate_entry_name`,
`case_collision`, `encrypted_entry`, `symlink_entry`, `special_file_entry`,
`entry_too_large`, `media_limit_exceeded`, `total_uncompressed_too_large`,
`expansion_ratio_exceeded`, `missing_required_file`, `forbidden_path`,
`disallowed_extension`, `junk_file`, `empty_file`, `duplicate_blob`,
`size_mismatch`, `checksum_mismatch`, `local_header_mismatch`,
`entry_read_error`. `sha256` appears on a duplicate group only when the core
API is called with `InspectOptions { sha256: true }`.

### Reports

`--format json` prints one JSON object. `--format sarif` emits SARIF 2.1.0 with
one rule per finding kind present and one result per finding. Each result points
at the archive and carries the entry path in
`locations[0].logicalLocations[0].fullyQualifiedName`. The archive URI is a
percent-encoded relative URI reference, so spaces, `#`, `%`, backslashes,
control characters, and non-ASCII characters are valid in SARIF.

Text reports escape control characters, backslashes, and invisible format
characters in archive paths, entry paths, messages, and extension labels, so an
entry name cannot inject report lines or terminal escape sequences. JSON output
uses standard JSON string escaping. Reports contain only the archive path as it
was given on the command line; no absolute host path is added.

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
into a failure. The core API also returns `InspectOptions { sha256: true }` to
add SHA-256 next to BLAKE3 on duplicate groups.

## Repair safety

- The input archive is never opened for writing. When the resolved output path
  equals the input path (including through relative paths or symlinks), the
  command refuses with exit code 2.
- Repair refuses archives with duplicate entry names (the ZIP index cannot
  represent both copies) and archives with traversal paths, instead of copying
  unsafe names or silently dropping data.
- The new archive is written to a temporary file (`NamedTempFile`) in the
  target folder, flushed with `sync_all`, then renamed into place. If copying
  fails, the temporary file is removed and no partial output remains.
- Kept entries keep their names, order, original stored/deflated method, and
  the low 9 permission bits (`mode & 0o777`). Every kept entry is written as a
  regular file: symlink and other special file types, and setuid/setgid/sticky
  bits, are not preserved.
- The command prints a JSON change manifest with `kept`, `removed`, and
  `deduplicated` entries plus byte totals.

## Benchmarks

`scripts/bench.py` uses only the Python standard library (plus `cc` to compile
`scripts/measure.c` when available). It builds small, medium, and large archives
(2, 24, and 128 MiB of mixed random and compressible data with about 3.5%
duplicate blobs and a few junk files), then runs `packlint check --preset
generic --format json`, `packlint stats --json`, and `unzip -t` on each archive.

```bash
python3 scripts/bench.py --repeat 3      # builds release, regenerates archives, writes results
python3 scripts/bench.py --no-build      # reuse the existing release binary
```

Latest run (Linux 4.19.0-gvisor x86_64, 2 logical CPUs, release build, UnZip 6.00):

| Archive | Compressed (MiB) | Uncompressed (MiB) | Entries | Command | Wall time (s) | Peak RSS (MiB) | Exit |
|---|---:|---:|---:|---|---:|---:|---:|
| small | 1.4 | 2.0 | 157 | check | 0.028 | 7.8 | 0 |
| small | 1.4 | 2.0 | 157 | stats | 0.019 | 7.5 | 0 |
| small | 1.4 | 2.0 | 157 | unzip -t | 0.032 | 8.7 | 0 |
| medium | 16.4 | 23.9 | 1207 | check | 0.228 | 8.4 | 0 |
| medium | 16.4 | 23.9 | 1207 | stats | 0.109 | 8.5 | 0 |
| medium | 16.4 | 23.9 | 1207 | unzip -t | 0.218 | 7.9 | 0 |
| large | 87.5 | 123.9 | 5007 | check | 0.824 | 13.7 | 0 |
| large | 87.5 | 123.9 | 5007 | stats | 0.645 | 10.0 | 0 |
| large | 87.5 | 123.9 | 5007 | unzip -t | 1.324 | 7.6 | 0 |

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
- The Python package is not published to PyPI yet. The module was verified by
  building with Cargo and copying `target/debug/libpacklint.so` to
  `packlint.so` on `PYTHONPATH` (Python 3.12). Building an installable wheel
  with maturin remains the next packaging step.

## Development

```bash
cargo build --workspace      # zero warnings
cargo test --workspace       # 76 tests: 32 core + 12 CLI + 32 hostile integration tests
```

Continuous integration runs `cargo build --workspace --locked` (with warnings
as errors) and `cargo test --workspace --locked` on Ubuntu. The release workflow
builds binaries for Linux x86_64, Linux aarch64, macOS x86_64, macOS arm64 and
Windows x86_64, and attaches them to the release with a `SHA256SUMS.txt` file.

The tests build their own ZIP fixtures. `crates/packlint-core/src/test_zip.rs`
writes stored entries with raw headers so tests can create unsafe names,
symlinks, duplicate names, wrong CRCs, wrong sizes, and mismatched local
headers. `tests/hostile/mod.rs` is a shared hostile-archive builder (raw
headers, flags, fake sizes, fixed-Huffman deflate bombs) used by
`crates/packlint-cli/tests/hostile_suite/`; fixtures are generated by code at
run time, so no binary archives are committed. See [REDTEAM.md](REDTEAM.md) for
the attacks, the bugs found, and the tests that cover them. Other scripts:

- `scripts/demo.py`, `scripts/demo_session.sh`, `scripts/render_terminal_svg.py`
  build the demo packs and regenerate [docs/DEMO.md](docs/DEMO.md) output and
  `docs/demo.svg`.
- `scripts/bench.py` and `scripts/measure.c` produce the benchmark tables.
- `install.sh` installs a release binary; `sh -n install.sh` checks its syntax.

Supported by fixture tests:

- valid pack passing `addon-pack`
- zip-slip paths (`../`, `/abs`, drive prefix, backslash, UNC, encoded and Unicode variants)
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
