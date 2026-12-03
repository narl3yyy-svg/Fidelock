"""Desktop app: serves the Fidelock web app on 127.0.0.1 and stores the wallet in
your data folder (shared with the command line). Opens it in an app window.

Security:
  * listens on 127.0.0.1 only, on a random port
  * every API call needs a random 256-bit token that only the opened window knows
  * the Host header must be 127.0.0.1:<port> (blocks DNS-rebinding attacks)
  * strict Content-Security-Policy; static files only from the app folder
  * the app window uses its own browser profile, so extensions cannot read it
  * exits by itself shortly after the window closes
"""

import hmac
import http.server
import os
import secrets
import shutil
import socketserver
import subprocess
import sys
import threading
import time
import webbrowser

from .store import wallet_path, prefs_path, read_text, atomic_write, set_aside, data_dir
from .walletfile import parse_wallet_file

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; "
       "connect-src 'self' https: wss: http://127.0.0.1:* http://localhost:*; manifest-src 'self'; media-src 'self' blob:; base-uri 'none'; "
       "form-action 'none'; frame-ancestors 'none'")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".svg": "image/svg+xml", ".png": "image/png", ".json": "application/json", ".webmanifest": "application/manifest+json"}
MAX_BODY = 2 * 1024 * 1024


def web_root():
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, "..", "web"), os.path.join(here, "web")):
        if os.path.isfile(os.path.join(cand, "index.html")):
            return os.path.realpath(cand)
    raise SystemExit("Cannot find the Fidelock web files. Reinstall Fidelock.")


class State:
    token = secrets.token_hex(32)
    last_ping = None
    started = time.time()


def make_handler(root, port):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "Fidelock"
        sys_version = ""
        timeout = 15  # a connection that stalls is closed instead of holding a thread forever

        def log_message(self, *args):
            pass

        def _headers(self, status, ctype="text/plain; charset=utf-8", length=0):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.end_headers()

        def _send(self, status, body=b"", ctype="text/plain; charset=utf-8"):
            if isinstance(body, str):
                body = body.encode()
            self._headers(status, ctype, len(body))
            if self.command != "HEAD":
                self.wfile.write(body)

        def _host_ok(self):
            return self.headers.get("Host", "") in allowed_hosts

        def _authorized(self):
            tok = self.headers.get("x-fidelock-token", "")
            return hmac.compare_digest(tok.encode(), State.token.encode())

        def _api(self):
            if not self._host_ok() or not self._authorized():
                return self._send(403, "forbidden")
            key = self.path[len("/api/"):].split("?")[0]
            if key == "ping":
                State.last_ping = time.time()
                return self._send(204)
            paths = {"wallet": wallet_path(), "prefs": prefs_path()}
            if key == "location" and self.command == "GET":
                return self._send(200, data_dir())
            if key not in paths:
                return self._send(404)
            path = paths[key]
            if self.command == "GET":
                text = read_text(path)
                return self._send(404) if text is None else self._send(200, text)
            if self.command == "PUT":
                n = int(self.headers.get("Content-Length", "0"))
                if n <= 0 or n > MAX_BODY:
                    return self._send(413, "too large")
                text = self.rfile.read(n).decode("utf-8")
                if key == "wallet":
                    try:
                        parse_wallet_file(text)
                    except ValueError as e:
                        return self._send(400, str(e))
                    existing = read_text(path)
                    if existing is not None and existing != text:
                        set_aside(path, "replaced")
                atomic_write(path, text)
                return self._send(204)
            if self.command == "DELETE":
                set_aside(path, "removed")
                return self._send(204)
            return self._send(405)

        def _static(self):
            if not self._host_ok():
                return self._send(403, "forbidden")
            rel = self.path.split("?")[0].split("#")[0]
            if rel in ("", "/"):
                rel = "/index.html"
            full = os.path.realpath(os.path.join(root, rel.lstrip("/")))
            ext = os.path.splitext(full)[1]
            if not full.startswith(root + os.sep) or ext not in TYPES or not os.path.isfile(full):
                return self._send(404, "not found")
            with open(full, "rb") as f:
                body = f.read()
            self._send(200, body, TYPES[ext])

        def do_GET(self):
            return self._api() if self.path.startswith("/api/") else self._static()

        def do_HEAD(self):
            return self.do_GET()

        def do_PUT(self):
            return self._api() if self.path.startswith("/api/") else self._send(405)

        def do_POST(self):
            return self._api() if self.path.startswith("/api/") else self._send(405)

        def do_DELETE(self):
            return self._api() if self.path.startswith("/api/") else self._send(405)

    return Handler


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = False


BROWSERS_LINUX = ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "brave-browser", "brave",
                  "microsoft-edge", "microsoft-edge-stable", "vivaldi-stable", "vivaldi", "helium", "thorium-browser",
                  "ungoogled-chromium", "opera"]
BROWSERS_MAC = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
                "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi"]


def open_app_window(url):
    profile = os.path.join(data_dir(), "app-window")
    flags = [f"--app={url}", f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check",
             "--disable-extensions", "--disable-sync", "--window-size=520,860"]
    candidates = BROWSERS_MAC if sys.platform == "darwin" else [shutil.which(b) for b in BROWSERS_LINUX]
    for exe in candidates:
        if exe and os.path.exists(exe):
            try:
                subprocess.Popen([exe] + flags, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                return True
            except OSError:
                continue
    # Firefox with its own private profile, also isolated from your extensions.
    ff = "/Applications/Firefox.app/Contents/MacOS/firefox" if sys.platform == "darwin" else shutil.which("firefox")
    if ff and os.path.exists(ff):
        ffprofile = os.path.join(data_dir(), "app-window-firefox")
        os.makedirs(ffprofile, mode=0o700, exist_ok=True)
        try:
            subprocess.Popen([ff, "--no-remote", "--profile", ffprofile, "--new-window", url],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            return True
        except OSError:
            pass
    return webbrowser.open(url, new=1)


def run(show=True, port=0, browser=False):
    root = web_root()
    srv = Server(("127.0.0.1", port), None)
    actual = srv.server_address[1]
    srv.RequestHandlerClass = make_handler(root, actual)
    url = f"http://127.0.0.1:{actual}/?desktop={State.token}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    # Native window first (Linux with Qt WebEngine); it closes the app when it closes.
    if show and not browser and sys.platform.startswith("linux"):
        from . import window
        if window.available():
            try:
                window.run(url, actual, os.path.join(root, "icon-512.png"))
                srv.shutdown()
                return
            except Exception as e:  # no display, broken Qt, ...: fall back to a browser window
                print(f"The native window could not start ({e}). Opening a browser window instead.", file=sys.stderr)
        else:
            print("Tip: install the native window with ./install.sh (or your package manager's python3-pyqt6 WebEngine package).", file=sys.stderr)
    if show:
        if not open_app_window(url):
            print("Open this address in your browser:\n" + url)
    else:
        print("Open this address in your browser (keep it private):\n" + url, flush=True)
    print("Fidelock is running. Close the window to quit.", flush=True)
    try:
        while True:
            time.sleep(2)
            now = time.time()
            if State.last_ping is None:
                if now - State.started > 180:
                    break
            elif now - State.last_ping > 200:  # hidden windows ping only about once a minute
                break
    except KeyboardInterrupt:
        pass
    srv.shutdown()
