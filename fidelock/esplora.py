"""Esplora REST client (mempool.space, blockstream.info, or your own server)."""

import json
import math
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

TIMEOUT = 6
USER_AGENT = "Fidelock"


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
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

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

    def txs(self, a):
        return self.get_json(f"/address/{a}/txs")

    def tip_height(self):
        h = int(self._request("/blocks/tip/height").decode().strip())
        if h < 0:
            raise ValueError("Invalid block height from server.")
        return h

    def fee_rates(self):
        est = self.get_json("/fee-estimates")

        def pick(*targets):
            for t in targets:
                v = est.get(t)
                if isinstance(v, (int, float)) and v > 0 and math.isfinite(v):
                    return min(1000, max(1, math.ceil(v)))
            return None
        fast = pick("1", "2", "3") or 10
        normal = min(fast, pick("6", "4", "3") or fast)
        slow = min(normal, pick("144", "72", "25", "12") or normal)
        return {"fast": fast, "normal": normal, "slow": slow}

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
