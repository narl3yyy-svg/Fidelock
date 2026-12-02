"""Native desktop window for Fidelock on Linux, using the system's Qt WebEngine
(package python3-pyqt6.qtwebengine or your distribution's equivalent).

The window shows the same interface as the web app, served by Fidelock's local
server, with these rules:
  * it can only load Fidelock's own local address; every other link opens in your
    normal browser, and nothing else can be loaded inside the window
  * it uses a private in-memory browser profile: no cookies, cache or history are kept
  * files the app saves (wallet backups, key files) go through a Save dialog, so you
    can put them straight onto a USB stick
"""

import os
import sys

# Render without the GPU. With some drivers (for example NVIDIA on Wayland) Qt
# WebEngine's GPU path shows only a black window. Software rendering works on every
# system, is plenty fast for a wallet, and keeps the graphics driver out of the
# wallet window. This must be set before Qt WebEngine starts. FIDELOCK_GPU=1 opts out.
if not os.environ.get("FIDELOCK_GPU"):
    _flags = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "")
    for _f in ("--disable-gpu", "--disable-gpu-compositing"):
        if _f not in _flags.split():
            _flags = (_flags + " " + _f).strip()
    os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = _flags


def available():
    try:
        import PyQt6.QtWebEngineWidgets  # noqa: F401
        return True
    except Exception:
        return False


def _downloads_dir():
    d = os.path.expanduser("~/Downloads")
    return d if os.path.isdir(d) else os.path.expanduser("~")


def run(url, port, icon_path=None):
    """Opens the window and blocks until it is closed. Raises if Qt cannot start."""
    from PyQt6.QtCore import QUrl
    from PyQt6.QtGui import QIcon, QDesktopServices
    from PyQt6.QtWidgets import QApplication, QMainWindow, QFileDialog, QMessageBox
    from PyQt6.QtWebEngineWidgets import QWebEngineView
    from PyQt6.QtWebEngineCore import QWebEngineProfile, QWebEnginePage, QWebEngineSettings

    def is_local(qurl):
        return qurl.scheme() == "http" and qurl.host() == "127.0.0.1" and qurl.port() == port

    def open_outside(qurl):
        if qurl.scheme() in ("https", "http") and not is_local(qurl):
            QDesktopServices.openUrl(qurl)

    app = QApplication.instance() or QApplication([sys.argv[0]])
    app.setApplicationName("Fidelock")
    app.setDesktopFileName("fidelock")
    if icon_path and os.path.exists(icon_path):
        app.setWindowIcon(QIcon(icon_path))

    profile = QWebEngineProfile(app)  # no name: private, in memory only
    profile.setHttpCacheType(QWebEngineProfile.HttpCacheType.MemoryHttpCache)
    profile.setPersistentCookiesPolicy(QWebEngineProfile.PersistentCookiesPolicy.NoPersistentCookies)

    class ExternalPage(QWebEnginePage):
        """Catches links that ask for a new window and hands them to the system browser."""
        def acceptNavigationRequest(self, qurl, nav_type, is_main):
            open_outside(qurl)
            self.deleteLater()
            return False

    class Page(QWebEnginePage):
        def acceptNavigationRequest(self, qurl, nav_type, is_main):
            if is_local(qurl) or qurl.scheme() in ("data", "blob", "about"):
                return True
            if nav_type == QWebEnginePage.NavigationType.NavigationTypeLinkClicked:
                open_outside(qurl)
            return False

        def createWindow(self, _type):
            return ExternalPage(profile, self)

        def chooseFiles(self, mode, old_files, accepted):
            # Opening a wallet shows .fidelock files only, payment files .psbt first. A key
            # file can be any file (for example an SSH private key), so that picker shows everything.
            start = os.path.expanduser("~")
            if any(str(a).lower() == ".fidelock" for a in accepted):
                path, _ = QFileDialog.getOpenFileName(win, "Open a Fidelock wallet file", start, "Fidelock wallet (*.fidelock)")
                if path and not path.lower().endswith(".fidelock"):
                    return []
            elif any(str(a).lower() == ".psbt" for a in accepted):
                path, _ = QFileDialog.getOpenFileName(win, "Choose a payment file", start, "Payment files (*.psbt);;All files (*)")
            else:
                path, _ = QFileDialog.getOpenFileName(win, "Choose your key file", start, "All files (*)")
            return [path] if path else []

        def javaScriptConsoleMessage(self, level, message, line, source):
            if os.environ.get("FIDELOCK_DEBUG"):
                print(f"[page] {message} ({source}:{line})", file=sys.stderr)

    win = QMainWindow()
    win.setWindowTitle("Fidelock")
    win.resize(520, 880)
    win.setMinimumSize(380, 560)
    view = QWebEngineView(win)
    page = Page(profile, view)
    s = page.settings()
    s.setAttribute(QWebEngineSettings.WebAttribute.JavascriptCanAccessClipboard, True)
    s.setAttribute(QWebEngineSettings.WebAttribute.JavascriptCanOpenWindows, True)
    s.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, False)
    s.setAttribute(QWebEngineSettings.WebAttribute.PluginsEnabled, False)
    view.setPage(page)
    win.setCentralWidget(view)

    def on_download(item):
        suggested = item.downloadFileName() or "fidelock-file"
        path, _ = QFileDialog.getSaveFileName(win, "Save file", os.path.join(_downloads_dir(), suggested))
        if not path:
            item.cancel()
            return
        item.setDownloadDirectory(os.path.dirname(path))
        item.setDownloadFileName(os.path.basename(path))

        def finished():
            if item.state() != item.DownloadState.DownloadCompleted:
                QMessageBox.warning(win, "Fidelock", f"Saving {os.path.basename(path)} failed. Try another location.")
        item.isFinishedChanged.connect(finished)
        item.accept()

    profile.downloadRequested.connect(on_download)
    view.load(QUrl(url))
    win.show()
    app.exec()
