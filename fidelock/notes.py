"""Private payment notes and the history export (CSV). Standard library only.

Same format as web/js/core/notes.js: sealed with XChaCha20-Poly1305 under a key derived
from the live wallet's secret, one sealed box per wallet id, kept with the settings."""

import base64
import json
import re
import time

from .crypto import hmac_sha256, random_bytes, xchacha20poly1305_seal, xchacha20poly1305_open

MAX_NOTE = 200
_TXID = re.compile(r"^[0-9a-f]{64}$")


def _key(live_seed):
    return hmac_sha256(live_seed, b"fidelock-notes-v1")


def _aad(wallet_id):
    return ("fidelock:notes:1:" + wallet_id).encode()


def clean_note(text):
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text or ""))
    return re.sub(r"\s+", " ", text).strip()[:MAX_NOTE]


def open_notes(box, live_seed, wallet_id):
    """The notes of one wallet; {} when there are none or they cannot be opened."""
    if not box or box.get("v") != 1:
        return {}
    try:
        pt = xchacha20poly1305_open(_key(live_seed), base64.b64decode(box["nonce"]), base64.b64decode(box["data"]), _aad(wallet_id))
        obj = json.loads(pt.decode())
        return {t: clean_note(n) for t, n in obj.items() if _TXID.match(t) and isinstance(n, str) and n}
    except Exception:
        return {}


def seal_notes(notes, live_seed, wallet_id):
    nonce = random_bytes(24)
    data = xchacha20poly1305_seal(_key(live_seed), nonce, json.dumps(notes).encode(), _aad(wallet_id))
    return {"v": 1, "nonce": base64.b64encode(nonce).decode(), "data": base64.b64encode(data).decode()}


def btc_text(sats):
    neg, a = sats < 0, abs(sats)
    return ("-" if neg else "") + f"{a // 100_000_000}.{a % 100_000_000:08d}"


_KIND = {"received": "Received", "sent": "Sent", "to-vault": "Moved to cold vault", "to-live": "Moved to live wallet",
         "self": "Cancelled (returned)"}


def _cell(v, text=False):
    s = "" if v is None else str(v)
    if text and s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    return '"' + s.replace('"', '""') + '"'


def history_csv(history, notes=None):
    """One row per payment, oldest first (same columns as the app's export)."""
    notes = notes or {}
    head = ["Date (UTC)", "Status", "Type", "Account", "Amount (BTC)", "Fee (BTC)", "Change in wallet (BTC)", "Transaction ID", "Note"]
    rows = [",".join(_cell(v) for v in head)]
    for t in sorted(history, key=lambda t: (t["time"], t["txid"])):
        change = t["live"] + t["vault"]
        kind = t["kind"]
        outgoing = change < 0 or kind in ("to-vault", "to-live")
        amount = {"received": change, "sent": -(t.get("external") or 0), "to-vault": t["vault"], "to-live": t["live"]}.get(kind, 0)
        if kind == "to-vault":
            account = "Live → Cold vault"
        elif kind == "to-live":
            account = "Cold vault → Live"
        elif (t["vault"] > 0 >= t["live"]) if kind == "received" else t["vault"] < 0:
            account = "Cold vault"
        else:
            account = "Live"
        date = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t["time"]))
        cells = [date, "Confirmed" if t["confirmed"] else "Pending", _KIND.get(kind, kind), account, btc_text(amount),
                 btc_text(t["fee"]) if outgoing and t.get("fee") else "", btc_text(change), t["txid"]]
        rows.append(",".join([_cell(v) for v in cells] + [_cell(notes.get(t["txid"], ""), True)]))
    return "\r\n".join(rows) + "\r\n"
