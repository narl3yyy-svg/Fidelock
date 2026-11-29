"""Files on disk: the wallet and preferences, in the per-user data folder.

Writes are atomic (temporary file, fsync, rename) and readable only by you.
Nothing is ever deleted: a replaced or removed wallet is kept under a new name.
"""

import json
import os
import shutil
import sys
import time


def data_dir():
    override = os.environ.get("FIDELOCK_HOME")
    if override:
        d = override
    elif sys.platform == "darwin":
        d = os.path.expanduser("~/Library/Application Support/Fidelock")
    else:
        d = os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"), "fidelock")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def wallet_path():
    return os.path.join(data_dir(), "wallet.fidelock")


def prefs_path():
    return os.path.join(data_dir(), "prefs.json")


def atomic_write(path, text):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, f".{os.path.basename(path)}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    try:
        dfd = os.open(d, os.O_RDONLY)
        os.fsync(dfd)
        os.close(dfd)
    except OSError:
        pass


def read_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def set_aside(path, why):
    """Keeps an old file under a new name instead of deleting it."""
    if os.path.exists(path):
        stamp = time.strftime("%Y%m%d-%H%M%S")
        base, ext = os.path.splitext(path)
        os.replace(path, f"{base}.{why}-{stamp}{ext}")


def load_prefs():
    t = read_text(prefs_path())
    try:
        p = json.loads(t) if t else {}
    except ValueError:
        p = {}
    p.setdefault("settings", {})
    p.setdefault("secret", None)
    return p


def save_prefs(p):
    atomic_write(prefs_path(), json.dumps(p, indent=2))


def copy_verified(src, dest):
    """Copies src to dest (a file or a folder) and checks the copy byte for byte."""
    if os.path.isdir(dest):
        dest = os.path.join(dest, os.path.basename(src))
    tmp = dest + ".tmp"
    shutil.copyfile(src, tmp)
    with open(tmp, "rb") as f:
        os.fsync(f.fileno())
    os.replace(tmp, dest)
    with open(src, "rb") as a, open(dest, "rb") as b:
        if a.read() != b.read():
            raise IOError(f"The copy at {dest} does not match. The drive may be failing.")
    return dest
