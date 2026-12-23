# Demo

A copy-paste session with real output. `packlint` checks the files, reports
problems, and repairs the fixable ones without touching the input archive.

![packlint terminal demo](demo.svg)

## Run it yourself

```bash
git clone https://github.com/helpvarsai-alt/packlint
cd packlint
cargo build --release
export PATH="$PWD/target/release:$PATH"

python3 scripts/demo.py                                # writes demo.zip and broken.zip
packlint check broken.zip                              # zip slip, bad CRC, zip bomb -> exit 1
packlint check demo.zip --preset addon-pack            # case collision, symlink, junk, ... -> exit 1
packlint repair demo.zip --out demo-trimmed.zip --strip-junk --dedupe
packlint check demo-trimmed.zip --preset addon-pack    # junk and duplicate blob are gone
packlint stats demo.zip --top 3
```

`scripts/demo.py` writes the two sample archives with raw ZIP headers, so it
can include entries that a normal zip tool will not produce: a wrong CRC32, a
symbolic link entry, a case collision, a zip-slip name, and a 4 MiB run of
zeros that deflates to about 4 KiB.

## Recorded session

The output below is the real output of the commands above, captured by
`scripts/demo_session.sh` into `docs/demo.txt` and rendered to `docs/demo.svg`
by `scripts/render_terminal_svg.py`.

```console
$ python3 demo.py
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

$ packlint repair demo.zip --out demo-trimmed.zip --strip-junk --dedupe
{
  "input": "demo.zip",
  "output": "demo-trimmed.zip",
  "dry_run": false,
  "kept": [
    "manifest.json",
    "textures/hero.png",
    "textures/Logo.png",
    "textures/logo.png",
    "textures/link.png",
    "tools/setup.exe",
    "notes/empty.txt"
  ],
  "removed": [
    {
      "path": ".DS_Store",
      "reason": "junk",
      "bytes": 32
    }
  ],
  "deduplicated": [
    {
      "path": "textures/hero_copy.png",
      "kept_path": "textures/hero.png",
      "blake3": "ffcad60cfaaae98d9f040e4300370180c3f68851125d297b5ddfac639caa3265",
      "bytes": 4096
    }
  ],
  "kept_bytes": 6223,
  "removed_bytes": 32,
  "deduplicated_bytes": 4096
}

$ packlint check demo-trimmed.zip --preset addon-pack
Archive: demo-trimmed.zip (1.7 KiB, 7 entries, 7 files)
Sizes: 6.1 KiB uncompressed / 993 B compressed (ratio 3.5x)
Result: FAIL (2 errors, 1 warning)
Findings:
  warning [empty_file] notes/empty.txt: entry is an empty file
  error   [case_collision] textures/logo.png: collides with `textures/Logo.png` on case-insensitive file systems
  error   [disallowed_extension] tools/setup.exe: extension `.exe` is not allowed

$ packlint stats demo.zip --top 3
Archive: demo.zip (2.2 KiB, 9 entries, 0 directories)
Sizes: 10.1 KiB uncompressed / 1.3 KiB compressed (ratio 4.5x)
Files: 9 (1 empty, 1 junk)
Duplicates: 1 group, 1 extra file, 4.0 KiB wasted
Largest entries (top 3):
    1.    4.0 KiB  textures/hero.png
    2.    4.0 KiB  textures/hero_copy.png
    3.    1.0 KiB  textures/Logo.png
Extensions:
  .png        5 files    10.0 KiB
  .json       1 file        54 B
  (none)      1 file        32 B
  .exe        1 file        17 B
  .txt        1 file         0 B
```

## What to notice

- `broken.zip` exits 1 with three errors and still prints the full report.
- `demo.zip` exits 1 with three errors and three warnings under `addon-pack`.
- `repair` exits 0 and prints a JSON change manifest: `.DS_Store` is removed,
  and `textures/hero_copy.png` is dropped as a duplicate of
  `textures/hero.png`. The input file is never modified. The output archive is
  written to a temporary file and renamed into place.
- Kept entries are written as regular files. A symlink entry such as
  `textures/link.png` becomes a regular file with the target text as content,
  so the `symlink_entry` error disappears from the repaired archive.
- Errors that `repair` does not fix (`case_collision`, `disallowed_extension`)
  are still reported when the output is checked again.

## Regenerate the recording

```bash
cargo build --release
sh scripts/demo_session.sh > docs/demo.txt
python3 scripts/render_terminal_svg.py docs/demo.txt docs/demo.svg
```
