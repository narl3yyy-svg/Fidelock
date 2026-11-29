#!/bin/sh
# Runs the Fidelock web app on macOS, with nothing installed.
# It opens in your browser at http://127.0.0.1:47210 and keeps your wallet in that browser.
# For the Mac app and the command line, use ./installmac.sh instead.
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
PY=""
for p in /usr/bin/python3 /opt/homebrew/bin/python3 "$(command -v python3 || true)"; do
  [ -n "$p" ] && [ -x "$p" ] && "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1 && { PY=$p; break; }
done
if [ -z "$PY" ]; then
  echo "Python 3 is not set up yet. macOS will now offer to install Apple's Command Line Tools."
  xcode-select --install 2>/dev/null || true
  echo "Run ./runmac.sh again when they have finished installing."
  exit 1
fi
exec "$PY" -I "$DIR/fidelock/webapp.py"
