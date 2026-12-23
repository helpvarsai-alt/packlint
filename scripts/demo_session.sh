#!/bin/sh
# Run the demo commands with printed prompts. Output goes to docs/demo.txt and
# is rendered to docs/demo.svg by scripts/render_terminal_svg.py.
#
# Usage: scripts/demo_session.sh [packlint-binary]
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
bin="${1:-$root/target/release/packlint}"
PATH="$(cd "$(dirname "$bin")" && pwd):$PATH"
export PATH

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM
cp "$root/scripts/demo.py" "$work/demo.py"
cd "$work" || exit 1

run() {
    printf '$ %s\n' "$*"
    "$@" 2>&1
    printf '\n'
}

run python3 demo.py
run packlint check broken.zip
run packlint check demo.zip --preset addon-pack
run packlint repair demo.zip --out demo-trimmed.zip --strip-junk --dedupe
run packlint check demo-trimmed.zip --preset addon-pack
run packlint stats demo.zip --top 3
