#!/bin/sh
# Runs every Fidelock test: JavaScript core, Python core, and both directions of
# wallet-file compatibility between the web app and the CLI/desktop app.
set -e
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "== JavaScript"; node tests/test_js.mjs --export "$tmp"
echo; echo "== Python"; python3 tests/test_py.py --cross "$tmp"
echo; echo "== Web app opens Python wallet"; node tests/test_js.mjs --import "$tmp" | tail -2
