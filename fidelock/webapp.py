"""Runs the Fidelock web app from this folder, with nothing installed.

    ./run.sh   (Linux)      ./runmac.sh   (macOS)

Serves web/ on http://127.0.0.1:47210 (this computer only) and opens it in your
browser. The port never changes, because a browser keeps a web wallet per address:
the same address means the same wallet every time. Standard library only, and it
imports nothing from outside this file.
"""

import http.server
import os
import socketserver
import sys
import urllib.request
import webbrowser

PORT = int(os.environ.get("FIDELOCK_PORT", "47210"))
ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "web"))
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; "
       "connect-src 'self' https: wss: http://127.0.0.1:* http://localhost:*; manifest-src 'self'; worker-src 'self'; media-src 'self' blob:; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".svg": "image/svg+xml", ".png": "image/png", ".json": "application/json", ".webmanifest": "application/manifest+json"}
HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "Fidelock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.headers.get("Host", "") not in HOSTS:
            return self._send(403, b"forbidden", "text/plain")
        rel = self.path.split("?")[0].split("#")[0]
        if rel in ("", "/"):
            rel = "/index.html"
        full = os.path.realpath(os.path.join(ROOT, rel.lstrip("/")))
        ext = os.path.splitext(full)[1]
        if not full.startswith(ROOT + os.sep) or ext not in TYPES or not os.path.isfile(full):
            return self._send(404, b"not found", "text/plain")
        with open(full, "rb") as f:
            self._send(200, f.read(), TYPES[ext])

    def do_HEAD(self):
        self.do_GET()

    def _send(self, status, body, ctype):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def already_running(url):
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            return b"<title>Fidelock</title>" in r.read()
    except Exception:
        return False


def main():
    if not os.path.isfile(os.path.join(ROOT, "index.html")):
        sys.exit("Cannot find the web app files. Run this from the Fidelock folder.")
    url = f"http://127.0.0.1:{PORT}/"
    try:
        srv = Server(("127.0.0.1", PORT), Handler)
    except OSError:
        if already_running(url):
            print(f"Fidelock web app is already running: {url}")
            webbrowser.open(url, new=2)
            return
        sys.exit(f"Port {PORT} is in use by another program. Run with another port, for example: FIDELOCK_PORT=47211 ./run.sh\n"
                 "Note: a different port is a different place in the browser, with its own wallet.")
    print("Fidelock web app")
    print(f"  Open:     {url}")
    print("  Storage:  your wallet stays in this browser on this computer, at exactly this address")
    print("  Backups:  download your wallet file and key file and copy them to at least two places")
    print("  Stop:     press Ctrl+C (your wallet stays saved in the browser)")
    webbrowser.open(url, new=2)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
