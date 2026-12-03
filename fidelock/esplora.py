"""Esplora REST client (mempool.space, blockstream.info, or your own server)."""

import json
import math
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

TIMEOUT = 6
# A server answer larger than this is refused instead of read into memory. Real answers
# are far smaller (an address's transaction list is at most a few hundred KB).
MAX_RESPONSE = 8 * 1024 * 1024
USER_AGENT = "Fidelock"



def round_fee_rate(v):
    """Rounds a fee rate to 0.1 sat/vB, as mempool.space shows it, between 0.1 and 1000."""
    return min(1000.0, max(0.1, math.floor(v * 10 + 0.5) / 10))


def _read_limited(resp, limit=MAX_RESPONSE):
    body = resp.read(limit + 1)
    if len(body) > limit:
        raise IOError("The server's answer was too large.")
    return body


class Esplora:
    def __init__(self, servers):
        self.servers = [s.rstrip("/") for s in servers]
        if not self.servers:
            raise ValueError("No blockchain server configured.")
        self.active = 0
        self._lock = threading.Lock()
        self._next_slot = 0.0
        self.pool = ThreadPoolExecutor(max_workers=3)

    def _pace(self):
        with self._lock:
            now = time.monotonic()
            wait = max(0.0, self._next_slot - now)
            self._next_slot = max(now, self._next_slot) + 0.06
        if wait:
            time.sleep(wait)

    def _fetch_one(self, base, path, data=None):
        self._pace()
        req = urllib.request.Request(base + path, data=data, headers={"User-Agent": USER_AGENT, "Content-Type": "text/plain"},
                                     method="POST" if data is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return r.status, _read_limited(r)
        except urllib.error.HTTPError as e:
            return e.code, _read_limited(e, 4096)

    def _request(self, path):
        last = None
        for rnd in range(4):
            for n in range(len(self.servers)):
                idx = (self.active + n) % len(self.servers)
                try:
                    started = time.monotonic()
                    status, body = self._fetch_one(self.servers[idx], path)
                    if status == 429 or status >= 500:
                        raise IOError(f"server busy ({status})")
                    # A slow answer (for example one dead address among several) moves
                    # later requests to the next server; a quick one keeps this one.
                    if time.monotonic() - started > 3 and len(self.servers) > 1:
                        self.active = (idx + 1) % len(self.servers)
                    else:
                        self.active = idx
                    if status != 200:
                        raise IOError(f"The blockchain server answered {status} for {path}")
                    return body
                except (OSError, urllib.error.URLError) as e:
                    last = e
            if rnd < 3:
                time.sleep(2 * 2 ** rnd)
        raise IOError(f"Could not reach the blockchain server. Check your connection. ({last})")

    def get_json(self, path):
        return json.loads(self._request(path))

    def address(self, a):
        return self.get_json(f"/address/{a}")

    def utxos(self, a):
        return self.get_json(f"/address/{a}/utxo")

    def txs_chain(self, a, last_txid):
        """The next 25 confirmed transactions, older than last_txid."""
        return self.get_json(f"/address/{a}/txs/chain/{last_txid}")

    def txs(self, a):
        return self.get_json(f"/address/{a}/txs")

    def tip_height(self):
        h = int(self._request("/blocks/tip/height").decode().strip())
        if h < 0:
            raise ValueError("Invalid block height from server.")
        return h

    def fee_rates(self):
        """Fee rates in sat/vB for fast (~10 min), normal (~30 min) and slow (~1 hour).
        mempool.space servers publish their own recommendation (what its website shows as
        High, Medium and Low priority); other servers give block-target estimates."""
        def clean(v):
            if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 and math.isfinite(v):
                return round_fee_rate(v)
            return None

        def order(fast, normal, slow):
            normal = min(fast, normal or fast)
            return {"fast": fast, "normal": normal, "slow": min(normal, slow or normal)}

        for path in ("/v1/fees/precise", "/v1/fees/recommended"):
            try:
                # One quick try on the current server: other servers do not have these paths.
                status, body = self._fetch_one(self.servers[self.active], path)
                if status == 200:
                    r = json.loads(body)
                    fast = clean(r.get("fastestFee"))
                    if fast:
                        return order(fast, clean(r.get("halfHourFee")), max(clean(r.get("minimumFee")) or 0.1, clean(r.get("hourFee")) or 0))
            except Exception:
                pass
        est = self.get_json("/fee-estimates")

        def pick(*targets):
            for t in targets:
                v = clean(est.get(t))
                if v:
                    return v
            return None
        return order(pick("1", "2") or 10, pick("3", "4", "2"), pick("6", "5", "4"))
    def broadcast(self, hex_tx, expected_txid):
        errors, ok = [], False
        for base in self.servers:
            try:
                status, body = self._fetch_one(base, "/tx", hex_tx.encode())
                text = body.decode(errors="replace").strip()
                if status == 200:
                    if text != expected_txid:
                        raise IOError("server returned an unexpected transaction id")
                    ok = True
                else:
                    errors.append(text[:300])
            except (OSError, urllib.error.URLError) as e:
                errors.append(str(e))
        if not ok:
            raise IOError("The network rejected the transaction: " + " | ".join(errors))
        return expected_txid

    def map(self, fn, items):
        return list(self.pool.map(fn, items))
