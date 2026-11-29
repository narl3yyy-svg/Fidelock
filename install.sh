#!/bin/sh
# Fidelock installer for Linux. No root, no downloads, no third-party packages.
#   ./install.sh            install or upgrade for this user
# Installs the desktop app and the fidelock command. (For the web app with nothing
# installed, use ./run.sh instead.)
# Installs:  ~/.local/lib/fidelock      program files
#            ~/.local/bin/fidelock      command
#            ~/.local/share/applications/fidelock.desktop   app menu entry
# Your wallet lives in ~/.local/share/fidelock and is never touched by this script.
set -eu

SRC=$(cd "$(dirname "$0")" && pwd)
LIB="${FIDELOCK_LIB:-$HOME/.local/lib/fidelock}"
BIN="${FIDELOCK_BIN:-$HOME/.local/bin}"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"

say() { printf '\033[1m%s\033[0m\n' "$*"; }
ok() { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die() { printf '\033[31mError:\033[0m %s\n' "$*" >&2; exit 1; }

say "Installing Fidelock"

# 1. Python 3.8 or newer (part of every mainstream Linux distribution)
PY=$(command -v python3 || true)
[ -n "$PY" ] || die "python3 is not installed. Install it with your package manager (for example: sudo apt install python3)."
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || die "Fidelock needs Python 3.8 or newer."
"$PY" -c 'import ssl, hashlib, json, http.server' 2>/dev/null || die "Your Python is missing standard modules (ssl/hashlib). Install the full python3 package."
ok "Python $("$PY" -c 'import platform; print(platform.python_version())')"

# 2. Self-test: checks every cryptographic building block on this machine
[ -f "$SRC/tests/test_py.py" ] || die "Run this script from the Fidelock folder."
if "$PY" -I "$SRC/tests/test_py.py" >/tmp/fidelock-selftest.$$ 2>&1; then
  ok "Self-test passed ($(tail -n 1 /tmp/fidelock-selftest.$$))"
  rm -f /tmp/fidelock-selftest.$$
else
  cat /tmp/fidelock-selftest.$$ >&2; rm -f /tmp/fidelock-selftest.$$
  die "Self-test failed. Fidelock was not installed. Please report this."
fi

# 3. Program files (replaced as a whole, so an upgrade never mixes versions)
mkdir -p "$(dirname "$LIB")" "$BIN" "$APPS"
STAGE="$LIB.new.$$"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp -R "$SRC/fidelock" "$SRC/web" "$STAGE/"
rm -f "$STAGE/fidelock/webapp.py"
cp "$SRC/LICENSE" "$SRC/README.md" "$STAGE/" 2>/dev/null || true
find "$STAGE" -name '__pycache__' -type d -prune -exec rm -rf {} +
rm -f "$STAGE/web/__test_wallet.json"
cat > "$STAGE/run.py" <<'EOF'
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from fidelock.cli import main
sys.exit(main())
EOF
chmod -R go-w "$STAGE"
rm -rf "$LIB.old"
[ -d "$LIB" ] && mv "$LIB" "$LIB.old"
mv "$STAGE" "$LIB"
rm -rf "$LIB.old"
ok "Program files in $LIB"

# 4. Command. -I keeps Python from loading anything outside Fidelock's own folder.
q=$(printf '%s' "$LIB/run.py" | sed "s/'/'\\\\''/g")
cat > "$BIN/fidelock" <<EOF
#!/bin/sh
exec "$PY" -I '$q' "\$@"
EOF
chmod 755 "$BIN/fidelock"
ok "Command: $BIN/fidelock"

# 5. App menu entry
cat > "$APPS/fidelock.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Fidelock
GenericName=Bitcoin Wallet
Comment=Self-custody Bitcoin wallet with a cold vault and Lightning
Exec="$BIN/fidelock" gui
Icon=$LIB/web/icon-512.png
Terminal=false
Categories=Office;Finance;
Keywords=bitcoin;wallet;lightning;crypto;
StartupNotify=true
EOF
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS" >/dev/null 2>&1 || true
ok "App menu entry: Fidelock"

# 6. Native window. Fidelock's own code needs nothing extra; the desktop window
#    uses Qt WebEngine from your distribution (a small Python binding package).
if "$PY" -c 'import PyQt6.QtWebEngineWidgets' >/dev/null 2>&1; then
  ok "Native desktop window (Qt WebEngine)"
else
  PKG=""; INSTALL=""
  if command -v apt-get >/dev/null 2>&1; then PKG="python3-pyqt6.qtwebengine"; INSTALL="sudo apt-get install -y $PKG"
  elif command -v dnf >/dev/null 2>&1; then PKG="python3-pyqt6-webengine"; INSTALL="sudo dnf install -y $PKG"
  elif command -v pacman >/dev/null 2>&1; then PKG="python-pyqt6-webengine"; INSTALL="sudo pacman -S --needed --noconfirm $PKG"
  fi
  if [ -n "$INSTALL" ] && [ -t 0 ]; then
    echo
    echo "  The desktop window needs one package from your distribution: $PKG"
    printf "  Install it now with \"%s\"? [Y/n] " "$INSTALL"
    read -r answer || answer=n
    case "$answer" in
      n|N|no|No) warn "Skipped. Fidelock will open in a browser window instead." ;;
      *) if sh -c "$INSTALL" && "$PY" -c 'import PyQt6.QtWebEngineWidgets' >/dev/null 2>&1; then ok "Native desktop window (Qt WebEngine)"
         else warn "Could not install $PKG. Fidelock will open in a browser window instead."; fi ;;
    esac
  else
    warn "For the native desktop window, install your distribution's PyQt6 WebEngine package ($([ -n "$PKG" ] && echo "$PKG" || echo "python3 PyQt6 WebEngine")). Until then Fidelock opens in a browser window."
  fi
fi

# 7. Friendly checks
case ":$PATH:" in *":$BIN:"*) ;; *) warn "$BIN is not on your PATH. Add this line to ~/.profile:  export PATH=\"$BIN:\$PATH\"" ;; esac
found=""
for b in chromium chromium-browser google-chrome google-chrome-stable brave-browser brave microsoft-edge microsoft-edge-stable vivaldi-stable vivaldi helium thorium-browser ungoogled-chromium opera; do
  command -v "$b" >/dev/null 2>&1 && { found=$b; break; }
done
"$PY" -c 'import PyQt6.QtWebEngineWidgets' >/dev/null 2>&1 || { [ -n "$found" ] && ok "Browser window fallback: $found (private profile, no extensions)" \
  || { command -v firefox >/dev/null 2>&1 && ok "Desktop window uses Firefox (private profile)" || warn "No Chromium-based browser or Firefox found. The desktop app will open in your default browser."; }; }

echo
say "Done."
echo "  Open Fidelock from your app menu, or run:  fidelock gui"
echo "  Command line help:                          fidelock --help"
echo "  Your wallet is stored in:                   ${XDG_DATA_HOME:-$HOME/.local/share}/fidelock"
