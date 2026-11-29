#!/bin/sh
# Runs the Fidelock web app on Linux, with nothing installed.
# It opens in your browser at http://127.0.0.1:47210 and keeps your wallet in that browser.
# For the desktop app and the command line, use ./install.sh instead.
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
PY=$(command -v python3 || true)
[ -n "$PY" ] || { echo "python3 is not installed. Install it with your package manager (for example: sudo apt install python3)." >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || { echo "Fidelock needs Python 3.8 or newer." >&2; exit 1; }
exec "$PY" -I "$DIR/fidelock/webapp.py"
