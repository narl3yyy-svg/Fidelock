#!/bin/sh
# Fidelock installer for macOS on Apple silicon (M1 and newer). No root, no downloads,
# no third-party packages.
#   ./installmac.sh         install or upgrade for this user
# (For the web app with nothing installed, use ./runmac.sh instead.)
# Installs:  ~/.local/lib/fidelock        program files
#            ~/.local/bin/fidelock        command
#            ~/Applications/Fidelock.app  app for Launchpad, Spotlight and the Dock
# Your wallet lives in ~/Library/Application Support/Fidelock and is never touched here.
set -eu

SRC=$(cd "$(dirname "$0")" && pwd)
LIB="${FIDELOCK_LIB:-$HOME/.local/lib/fidelock}"
BIN="${FIDELOCK_BIN:-$HOME/.local/bin}"
APP="$HOME/Applications/Fidelock.app"

say() { printf '\033[1m%s\033[0m\n' "$*"; }
ok() { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die() { printf '\033[31mError:\033[0m %s\n' "$*" >&2; exit 1; }

say "Installing Fidelock for macOS"

[ "$(uname -s)" = "Darwin" ] || die "This installer is for macOS. On Linux use ./install.sh"
if [ "$(uname -m)" != "arm64" ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" != "1" ]; then
  die "This installer is for Apple silicon Macs (M1 and newer). On Intel Macs, use the web app."
fi
ok "Apple silicon"

# 1. Python 3.8+ (comes with Apple's Command Line Tools)
PY=""
for p in /usr/bin/python3 /opt/homebrew/bin/python3 "$(command -v python3 || true)"; do
  [ -n "$p" ] && [ -x "$p" ] && "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1 && { PY=$p; break; }
done
if [ -z "$PY" ]; then
  warn "Python 3 is not set up yet. macOS will now offer to install Apple's Command Line Tools."
  xcode-select --install 2>/dev/null || true
  die "Run ./installmac.sh again when the Command Line Tools have finished installing."
fi
"$PY" -c 'import ssl, hashlib, json, http.server' 2>/dev/null || die "Your Python is missing standard modules."
ok "Python $("$PY" -c 'import platform; print(platform.python_version())') ($PY)"

# 2. Self-test
[ -f "$SRC/tests/test_py.py" ] || die "Run this script from the Fidelock folder."
LOG=$(mktemp)
if "$PY" -I "$SRC/tests/test_py.py" >"$LOG" 2>&1; then
  ok "Self-test passed ($(tail -n 1 "$LOG"))"; rm -f "$LOG"
else
  cat "$LOG" >&2; rm -f "$LOG"
  die "Self-test failed. Fidelock was not installed. Please report this."
fi

# 3. Program files
mkdir -p "$(dirname "$LIB")" "$BIN" "$HOME/Applications"
STAGE="$LIB.new.$$"
rm -rf "$STAGE"; mkdir -p "$STAGE"
cp -R "$SRC/fidelock" "$SRC/web" "$STAGE/"
rm -f "$STAGE/fidelock/webapp.py" "$STAGE/fidelock/window.py"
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
rm -rf "$LIB.old"; [ -d "$LIB" ] && mv "$LIB" "$LIB.old"
mv "$STAGE" "$LIB"; rm -rf "$LIB.old"
ok "Program files in $LIB"

# 4. Command
q=$(printf '%s' "$LIB/run.py" | sed "s/'/'\\\\''/g")
cat > "$BIN/fidelock" <<EOF
#!/bin/sh
exec "$PY" -I '$q' "\$@"
EOF
chmod 755 "$BIN/fidelock"
ok "Command: $BIN/fidelock"

# 5. Fidelock.app
rm -rf "$APP.new"
mkdir -p "$APP.new/Contents/MacOS" "$APP.new/Contents/Resources"
cat > "$APP.new/Contents/MacOS/Fidelock" <<EOF
#!/bin/sh
exec "$PY" -I '$q' gui
EOF
chmod 755 "$APP.new/Contents/MacOS/Fidelock"
cat > "$APP.new/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Fidelock</string>
  <key>CFBundleDisplayName</key><string>Fidelock</string>
  <key>CFBundleIdentifier</key><string>app.fidelock.wallet</string>
  <key>CFBundleVersion</key><string>1.0.9</string>
  <key>CFBundleShortVersionString</key><string>1.0.9</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>Fidelock</string>
  <key>CFBundleIconFile</key><string>Fidelock</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.finance</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF
# Icon, made with tools that ship with macOS (sips, iconutil)
ICONSET=$(mktemp -d)/Fidelock.iconset
mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s "$LIB/web/icon-512.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null 2>&1 || true
  d=$((s * 2)); [ $d -le 512 ] && sips -z $d $d "$LIB/web/icon-512.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null 2>&1 || true
done
iconutil -c icns "$ICONSET" -o "$APP.new/Contents/Resources/Fidelock.icns" 2>/dev/null || warn "Could not build the app icon (the app still works)."
rm -rf "$(dirname "$ICONSET")"
rm -rf "$APP"; mv "$APP.new" "$APP"
ok "App: $APP (find it in Launchpad or Spotlight)"

case ":$PATH:" in *":$BIN:"*) ;; *) warn "$BIN is not on your PATH. Add to ~/.zprofile:  export PATH=\"$BIN:\$PATH\"" ;; esac
if [ -d "/Applications/Google Chrome.app" ] || [ -d "/Applications/Brave Browser.app" ] || [ -d "/Applications/Microsoft Edge.app" ] || [ -d "/Applications/Chromium.app" ] || [ -d "/Applications/Vivaldi.app" ]; then
  ok "Desktop window uses a Chromium-based browser (private profile, no extensions)"
else
  warn "No Chrome, Brave, Edge or Chromium found. Fidelock will open in Safari instead."
fi

echo
say "Done."
echo "  Open Fidelock from Launchpad, or run:   fidelock gui"
echo "  Command line help:                      fidelock --help"
echo "  Your wallet is stored in:               ~/Library/Application Support/Fidelock"
