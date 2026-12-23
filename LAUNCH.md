# Launch drafts

Ready-to-post drafts. Nothing here has been posted. Vars posts these.

Repo: <https://github.com/helpvarsai-alt/packlint>

Facts to reuse in every post:

- One-line pitch: packlint checks, repairs and repacks ZIP and addon packs in one
  streaming pass, without unpacking them.
- Demo: clone the repo, run `python3 scripts/demo.py`, then
  `packlint check broken.zip` and `packlint check demo.zip --preset addon-pack`.
- Same demo is recorded in `docs/DEMO.md` and `docs/demo.svg`.
- Real numbers on the same three archives (157 / 1207 / 5007 entries, median of
  3 runs, Linux x86_64 gvisor VM, 2 logical CPUs):
  - small 1.4 MiB compressed / 2.0 MiB uncompressed: packlint check 0.028 s,
    7.8 MiB peak RSS; `unzip -t` 0.032 s, 8.7 MiB.
  - medium 16.4 / 23.9 MiB: packlint check 0.228 s, 8.4 MiB; `unzip -t` 0.218 s,
    7.9 MiB.
  - large 87.5 / 123.9 MiB: packlint check 0.824 s, 13.7 MiB; `unzip -t`
    1.324 s, 7.6 MiB.
- A 1 GiB zip bomb stays flat in memory (`tests/hostile/`).
- 76 tests pass: 32 core, 12 CLI, 32 hostile integration.
- MIT license. Prebuilt binaries for Linux x86_64/aarch64, macOS x86_64/arm64,
  Windows x86_64.
- Install: `curl -fsSL https://raw.githubusercontent.com/helpvarsai-alt/packlint/main/install.sh | sh`

---

## Show HN

**Title:** Show HN: Packlint – check, repair and repack ZIP packs without unpacking them

**Body:**

I kept running into broken ZIP packs from build scripts and addon stores: an
entry named `../evil.txt`, `Logo.png` next to `logo.png`, two copies of the
same 20 MB texture, a CRC that no longer matches, `.DS_Store` files, or a tiny
entry that inflates to gigabytes. The usual check is to unzip everything and
look around, or run `unzip -t`, which inflates every entry just to verify CRCs
and knows nothing about zip slip, case collisions, duplicates or pack rules.

packlint is a Rust CLI that reads the central directory first, streams every
entry in 64 KiB chunks, and reports findings as text, JSON or SARIF 2.1.0. It
catches zip slip (including encoded and Unicode forms), zip bombs, case
collisions after normalization, duplicate blobs by BLAKE3, bad CRCs and lying
sizes, symlink/device/encrypted entries, and rule violations from presets or a
TOML rules file. `repair` writes a cleaned copy (strip junk, drop duplicate
blobs) through a temp file and rename, and never touches the input. `stats`
shows sizes, duplicate waste and extension totals.

On three sample archives (2, 24 and 124 MiB uncompressed) `packlint check`
takes about the same time as `unzip -t` (0.03 s / 0.23 s / 0.82 s, median of 3
runs) and stays under 14 MiB peak RSS. A 1 GiB zip bomb stays flat in memory.

Quick demo:

```
git clone https://github.com/helpvarsai-alt/packlint
cd packlint
cargo build --release
export PATH="$PWD/target/release:$PATH"
python3 scripts/demo.py
packlint check broken.zip
packlint check demo.zip --preset addon-pack
```

`broken.zip` reports a zip-slip path, a bad CRC32 and a 911x expansion ratio.
`demo.zip` reports a case collision, a symlink entry, a disallowed `.exe`, junk
and a duplicate texture. The full session and numbers are in the README.

It is ZIP only (no 7z, RAR or tar), does not inspect nested archives, and
`repair` writes kept entries as regular files (symlink modes are not kept).
MIT licensed. Prebuilt binaries for Linux, macOS and Windows on the Releases
page, plus a one-line install script.

The red-team notes (each hostile archive, the bug found, the fix commit and
the test that covers it) are in REDTEAM.md: <https://github.com/helpvarsai-alt/packlint/blob/main/REDTEAM.md>

Feedback welcome, especially from people who ship addons or game mods and have
a check they always run by hand.

<https://github.com/helpvarsai-alt/packlint>

---

## r/rust

**Title:** packlint: a streaming ZIP/addon pack checker, repairer and repacker (zip slip, zip bombs, duplicate blobs, SARIF)

**Body:**

I built packlint after fixing one too many broken addon packs that had been
zipped by a build script. It is a Rust workspace with a CLI and a thin PyO3
wrapper. It never extracts a pack to disk.

What it does on `packlint check pack.zip --preset addon-pack`:

- reads the central directory, then streams entries in 64 KiB chunks;
- catches zip slip (`../`, absolute, drive letters, backslashes, percent-encoded
  and Unicode look-alikes), zip bombs (per-entry, total and expansion-ratio
  limits), case and normalization collisions, duplicate blobs by BLAKE3, bad
  CRCs, lying sizes, bad local headers, symlink/device/encrypted entries, OS
  junk, empty files, and rule violations (required files, forbidden globs, media
  limits);
- prints text, JSON, or SARIF 2.1.0 for code scanning;
- exits 0 (pass), 1 (findings, report still printed), or 2 (I/O or config error).

`packlint repair in.zip --out out.zip --strip-junk --dedupe` writes through a
temp file and rename, refuses unsafe paths and duplicate names, and never
touches the input. `packlint stats` shows largest entries, duplicate waste and
extension totals.

30-second demo:

```
git clone https://github.com/helpvarsai-alt/packlint
cd packlint
cargo build --release
export PATH="$PWD/target/release:$PATH"
python3 scripts/demo.py
packlint check broken.zip
packlint check demo.zip --preset addon-pack
```

`scripts/demo.py` writes the sample packs with raw headers, so they can carry
a wrong CRC, a symlink entry, a case collision, a zip-slip name and a 4 MiB run
of zeros that deflates to about 4 KiB.

Performance: on 2, 24 and 124 MiB uncompressed archives, `packlint check` took
0.028 s, 0.228 s and 0.824 s (median of 3), about the same as `unzip -t` on the
same files, with peak RSS of 7.8, 8.4 and 13.7 MiB. A 1 GiB bomb stays flat in
memory. The benchmark script and the tiny C RSS launcher are in `scripts/`.

There are 76 tests, including 32 hostile ones built from code-generated
fixtures (`tests/hostile/`): zip-slip variants, homoglyphs, duplicate names,
corrupt and prefixed archives, bombs, FIFOs, broken configs, report injection
and failed repairs. REDTEAM.md lists each attack, the bug it found, and the fix.

Limits: ZIP only; no nested-archive inspection; encrypted entry contents are
not decrypted; `repair` writes kept entries as regular files.

Code, README with the full tables, and prebuilt binaries:
<https://github.com/helpvarsai-alt/packlint>

I would like feedback on two things: the preset rules (do they fit addon work
for you?), and the JSON/SARIF shape if you plan to wire it into CI.

---

## r/devops

**Title:** packlint – check ZIP artifacts in CI without unpacking them (JSON/SARIF, exit codes, no extraction)

**Body:**

We ship a lot of ZIP artifacts: build outputs, addon packs, resource packs,
dataset bundles. The standard check is `unzip -t`, which inflates every entry
to verify CRCs and nothing else. It will happily pass an archive with a
`../evil.txt` entry, `Logo.png` next to `logo.png`, two copies of the same
texture, `.DS_Store` files, or a 4 KiB entry that expands to 4 GiB.

packlint is a single Rust binary that checks a pack in one streaming pass and
produces a report your CI can read:

```
packlint check pack.zip --preset addon-pack --format sarif > packlint.sarif
packlint check pack.zip --rules packlint.toml --strict --format json
packlint repair pack.zip --out fixed.zip --strip-junk --dedupe
packlint stats pack.zip --top 10
```

- Exit codes: 0 pass, 1 findings (report still printed), 2 I/O, corrupt archive,
  config or usage error. Easy to gate a pipeline.
- Text, JSON and SARIF 2.1.0 output. SARIF URIs are percent-encoded; text output
  escapes control characters so a hostile entry name cannot forge report lines.
- Presets (`generic`, `addon-pack`, `dataset`) plus TOML rules: required files,
  forbidden globs, per-extension media limits, per-entry and total size limits,
  expansion ratio, disallowed extensions.
- `repair` writes through a temp file and atomic rename, refuses unsafe paths
  and duplicate names, and never opens the input for writing.
- `check`, `stats` and `repair` reject FIFOs and device paths instead of hanging.

Speed/memory on the same archives (2, 24, 124 MiB uncompressed, median of 3):
`packlint check` 0.028 s / 0.228 s / 0.824 s and 7.8 / 8.4 / 13.7 MiB peak RSS;
`unzip -t` 0.032 s / 0.218 s / 1.324 s and 8.7 / 7.9 / 7.6 MiB. A 1 GiB zip
bomb stays flat in memory. So the extra checks do not cost you a slower step.

Try it in a scratch directory:

```
git clone https://github.com/helpvarsai-alt/packlint
cd packlint
cargo build --release
export PATH="$PWD/target/release:$PATH"
python3 scripts/demo.py
packlint check broken.zip
```

`broken.zip` reports a zip-slip path, a bad CRC32 and a 911x expansion ratio;
the report still prints and the exit code is 1.

Install: `curl -fsSL https://raw.githubusercontent.com/helpvarsai-alt/packlint/main/install.sh | sh`
(Prebuilt Linux x86_64/aarch64, macOS x86_64/arm64, Windows x86_64.) MIT.
Single binary, no system libraries, no extraction.

Limits: ZIP only, no nested-archive inspection, encrypted contents are not
inspected, `repair` writes kept entries as regular files. The hostile-input
notes and test coverage are in REDTEAM.md.

Repo: <https://github.com/helpvarsai-alt/packlint>

If you gate artifacts in CI, what check would you need before you would put
this in a pipeline?

---

## Lobsters

**Title:** packlint: streaming ZIP/addon pack checker, repairer and repacker

**Body:**

A ZIP file from a build tool or an addon store is a box of surprises: `../`
entries, look-alike Unicode path separators, `Logo.png` next to `logo.png`,
duplicate blobs, `.DS_Store`, wrong CRCs, and entries that inflate thousands of
times their stored size. The usual check is `unzip -t`, which inflates every
entry to check CRCs and does not look for any of that.

packlint is a Rust CLI (MIT) that checks a pack in one streaming pass without
extracting it, reports text, JSON or SARIF 2.1.0, and can repair or repack:

```
git clone https://github.com/helpvarsai-alt/packlint
cd packlint
cargo build --release
export PATH="$PWD/target/release:$PATH"
python3 scripts/demo.py
packlint check broken.zip
packlint check demo.zip --preset addon-pack
packlint repair demo.zip --out demo-trimmed.zip --strip-junk --dedupe
```

The demo reports a zip-slip entry, a bad CRC32, a 911x expansion ratio, a case
collision, a symlink entry, a disallowed `.exe`, junk and a duplicate texture.
`repair` removes the junk and the duplicate copy through a temp file and rename
and never modifies the input.

Design notes:

- Reads the central directory first and streams entry data in 64 KiB chunks.
  Peak RSS was 7.8–13.7 MiB on 2–124 MiB archives; a 1 GiB bomb stays flat.
- `packlint check` took 0.028 s / 0.228 s / 0.824 s on the three benchmark
  archives (median of 3), about the same as `unzip -t` on the same files.
- Path checks are lexical: zip-slip forms, percent-decoded up to two rounds,
  Unicode separators and dot confusables, invisible and control characters,
  trailing dots/spaces, over-long names, and collisions after normalization.
- Repair refuses traversal paths and duplicate names, and writes kept entries
  as regular files (symlink modes are not preserved).
- 76 tests, 32 of them hostile (code-generated fixtures in `tests/hostile/`).
  Each attack, the bug it found and the fix commit are in REDTEAM.md.

Limits: ZIP only; no nested archive inspection; encrypted entry contents are
not decrypted.

Repo and prebuilt binaries: <https://github.com/helpvarsai-alt/packlint>

---

## X thread

**1/7**
Shipping a ZIP pack? `unzip -t` checks CRCs by inflating everything, and stops
there. It says nothing about `../evil.txt`, `Logo.png` vs `logo.png`, duplicate
blobs, junk files, or a 4 KiB entry that expands to 4 GiB.

I built packlint to check, repair and repack ZIP packs without unpacking them.

**2/7**
30-second demo:

```
git clone https://github.com/helpvarsai-alt/packlint
cd packlint && cargo build --release
export PATH="$PWD/target/release:$PATH"
python3 scripts/demo.py
packlint check broken.zip
```

Output: expansion_ratio_exceeded 911.4x, path_traversal `../evil.txt`,
checksum_mismatch. Exit code 1, report still printed.

**3/7**
`packlint check demo.zip --preset addon-pack` finds a case collision
(`Logo.png` / `logo.png`), a symlink entry, a disallowed `.exe`, `.DS_Store`,
an empty file and a duplicate texture by BLAKE3.

Output is text, JSON, or SARIF 2.1.0 for code scanning.
Exit codes: 0 pass, 1 findings, 2 I/O or config error.

**4/7**
`packlint repair demo.zip --out fixed.zip --strip-junk --dedupe`

- writes a new archive through a temp file and atomic rename
- never opens the input for writing
- refuses traversal paths, duplicate names, and symlink output paths
- prints a JSON manifest of what was removed and deduplicated

**5/7**
Speed and memory, measured on the same archives (median of 3, Linux x86_64):

2 MiB unpacked: packlint check 0.028 s / 7.8 MiB peak RSS; unzip -t 0.032 s
24 MiB: 0.228 s / 8.4 MiB vs 0.218 s
124 MiB: 0.824 s / 13.7 MiB vs 1.324 s

A 1 GiB zip bomb stays flat in memory. Streaming, 64 KiB chunks, no extraction.

**6/7**
It was built against hostile archives: 32 red-team tests for zip slip variants,
homoglyphs, duplicate names, corrupt and prefixed archives, bombs, FIFOs,
broken configs, report injection, and failed repairs. Each bug found has a
fix commit and a test; REDTEAM.md lists them all. 76 tests pass in total.

Known limits: ZIP only, no nested archive inspection, encrypted contents not
inspected, repair writes kept entries as regular files.

**7/7**
MIT. Prebuilt binaries for Linux x86_64/aarch64, macOS x86_64/arm64 and Windows
x86_64. One-line install:

`curl -fsSL https://raw.githubusercontent.com/helpvarsai-alt/packlint/main/install.sh | sh`

Code, README, demo recording and release notes:
<https://github.com/helpvarsai-alt/packlint>

---

## Publishing later

Not done yet, by request. These are the exact commands Vars would run when the
project is ready to publish.

### 1. Push the repository and tag from a machine with Git credentials

The public repository exists at
<https://github.com/helpvarsai-alt/packlint> (public, description and topics
set, Issues and Discussions enabled), but it is still empty: the cloud VM that
made the commits has no Git credential, so the first push has not happened yet.
From a machine with Git credentials for `helpvarsai-alt`, run:

```bash
cd /path/to/packlint
git branch -m main                                   # if the branch is not already main
git remote add origin https://github.com/helpvarsai-alt/packlint.git
git push -u origin main
git tag -a v0.1.0 -m "packlint v0.1.0"
git push origin v0.1.0
```

The push of `main` runs `.github/workflows/ci.yml` (build with warnings as
errors, all 76 tests, `sh -n install.sh`). Pushing the `v0.1.0` tag runs
`.github/workflows/release.yml`, which builds the five platform archives and
attaches them plus `SHA256SUMS.txt` to the release. Check both runs with:

```bash
gh run list --repo helpvarsai-alt/packlint --limit 5
gh run watch --repo helpvarsai-alt/packlint
```

After the release exists, test the real install script once:

```bash
PACKLINT_INSTALL_DIR=/tmp/packlint-test sh install.sh
/tmp/packlint-test/packlint --version
```

### 2. crates.io (not published)

The workspace crates are `packlint-core` and `packlint-cli`; `packlint-py` is
not for crates.io. Check that the names are free and that the manifests have
the metadata crates.io requires (`description`, `license`, `repository`,
`readme`, `keywords`, `categories`) before publishing.

```bash
cargo login                    # paste a crates.io API token
cargo publish --dry-run -p packlint-core --locked
cargo publish -p packlint-core --locked
cargo publish --dry-run -p packlint-cli --locked
cargo publish -p packlint-cli --locked
```

### 3. PyPI (not published)

```bash
python3 -m pip install maturin
cd crates/packlint-py
maturin build --release --locked        # test the wheel in target/wheels
python3 -m pip install dist/packlint-*.whl
python3 -c "import packlint; print(packlint.inspect('../../demo.zip', None))"
maturin publish --locked                # needs a PyPI API token
```

### 4. Homebrew tap (not created)

```bash
gh repo create helpvarsai-alt/homebrew-packlint --public --description "Homebrew formula for packlint"
gh repo clone helpvarsai-alt/homebrew-packlint
mkdir -p homebrew-packlint/Formula
# Write homebrew-packlint/Formula/packlint.rb with:
#   url = "https://github.com/helpvarsai-alt/packlint/releases/download/v0.1.0/packlint-x86_64-apple-darwin.tar.gz"
#   sha256 = "<from SHA256SUMS.txt>"
#   version "0.1.0"
#   license "MIT"
#   install the "packlint" binary from the tarball (and an arm64 bottle later)
cd homebrew-packlint
git add Formula/packlint.rb
git commit -m "Add packlint 0.1.0 formula"
git push
brew audit --strict --new helpvarsai-alt/packlint/packlint
brew install helpvarsai-alt/packlint/packlint
```
