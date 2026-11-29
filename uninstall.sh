#!/bin/sh
# Removes the Fidelock program (Linux and macOS). Your wallet and settings are NOT
# removed; the script tells you where they are.
set -eu
LIB="${FIDELOCK_LIB:-$HOME/.local/lib/fidelock}"
BIN="${FIDELOCK_BIN:-$HOME/.local/bin}"
rm -rf "$LIB"
rm -f "$BIN/fidelock"
rm -f "${XDG_DATA_HOME:-$HOME/.local/share}/applications/fidelock.desktop"
[ "$(uname -s)" = "Darwin" ] && rm -rf "$HOME/Applications/Fidelock.app"
echo "Fidelock was removed."
if [ "$(uname -s)" = "Darwin" ]; then DATA="$HOME/Library/Application Support/Fidelock"; else DATA="${XDG_DATA_HOME:-$HOME/.local/share}/fidelock"; fi
echo "Your wallet was kept in: $DATA"
echo "Keep it (and your backups) until you no longer need the coins in it."
