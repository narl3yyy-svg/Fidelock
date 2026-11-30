"""Lightning: Nostr Wallet Connect (NIP-47) client, NIP-44 v2 / NIP-04 encryption,
BOLT11 decoding and Lightning addresses. Standard library only."""

import base64
import hashlib
import json
import os
import re
import socket
import ssl
import struct
import time
import urllib.parse
import urllib.request

from .crypto import (sha256, hmac_sha256, hkdf_extract, hkdf_expand, chacha20, equal, random_bytes,
                     aes_cbc_encrypt, aes_cbc_decrypt)
from .secp256k1 import schnorr_sign, schnorr_public_key, schnorr_verify, ecdh_x, is_valid_private_key
from .encoding import bech32_decode, convert_bits
from .tx import format_btc


# ---------- NIP-44 v2 ----------
def nip44_conversation_key(priv, pubx):
    return hkdf_extract(b"nip44-v2", ecdh_x(priv, pubx))


def calc_padded_len(n):
    if n <= 32:
        return 32
    next_power = 1 << (n - 1).bit_length()
    chunk = 32 if next_power <= 256 else next_power // 8
    return chunk * ((n - 1) // chunk + 1)


def _msg_keys(ck, nonce):
    k = hkdf_expand(ck, nonce, 76)
    return k[:32], k[32:44], k[44:76]


def nip44_encrypt(text, ck, nonce=None):
    nonce = nonce or random_bytes(32)
    pt = text.encode("utf-8")
    if not 1 <= len(pt) <= 65535:
        raise ValueError("invalid plaintext length")
    padded = struct.pack(">H", len(pt)) + pt + b"\x00" * (calc_padded_len(len(pt)) - len(pt))
    key, n12, hk = _msg_keys(ck, nonce)
    ct = chacha20(key, n12, 0, padded)
    return base64.b64encode(b"\x02" + nonce + ct + hmac_sha256(hk, nonce + ct)).decode()


def nip44_decrypt(payload, ck):
    if not payload or payload[0] == "#":
        raise ValueError("unsupported encryption version")
    d = base64.b64decode(payload)
    if len(d) < 99 or d[0] != 2:
        raise ValueError("unsupported encryption version")
    nonce, ct, mac = d[1:33], d[33:-32], d[-32:]
    key, n12, hk = _msg_keys(ck, nonce)
    if not equal(hmac_sha256(hk, nonce + ct), mac):
        raise ValueError("invalid message authentication")
    padded = chacha20(key, n12, 0, ct)
    n = struct.unpack(">H", padded[:2])[0]
    if n < 1 or 2 + n > len(padded) or len(padded) != 2 + calc_padded_len(n):
        raise ValueError("invalid padding")
    return padded[2:2 + n].decode("utf-8")


def nip04_encrypt(text, priv, pubx):
    iv = random_bytes(16)
    ct = aes_cbc_encrypt(ecdh_x(priv, pubx), iv, text.encode("utf-8"))
    return base64.b64encode(ct).decode() + "?iv=" + base64.b64encode(iv).decode()


def nip04_decrypt(payload, priv, pubx):
    ct, _, iv = payload.partition("?iv=")
    if not ct or not iv:
        raise ValueError("invalid nip04 payload")
    return aes_cbc_decrypt(ecdh_x(priv, pubx), base64.b64decode(iv), base64.b64decode(ct)).decode("utf-8")


# ---------- Nostr events ----------
def event_id(ev):
    ser = json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]], separators=(",", ":"), ensure_ascii=False)
    return sha256(ser.encode("utf-8")).hex()


def sign_event(ev, priv):
    out = dict(ev, pubkey=schnorr_public_key(priv).hex())
    out["id"] = event_id(out)
    out["sig"] = schnorr_sign(bytes.fromhex(out["id"]), priv, random_bytes(32)).hex()
    return out


def verify_event(ev):
    try:
        return event_id(ev) == ev["id"] and schnorr_verify(bytes.fromhex(ev["sig"]), bytes.fromhex(ev["id"]), bytes.fromhex(ev["pubkey"]))
    except (KeyError, ValueError, TypeError):
        return False


# ---------- minimal WebSocket client (RFC 6455) ----------
class WebSocket:
    def __init__(self, url, timeout=15):
        u = urllib.parse.urlparse(url)
        if u.scheme not in ("ws", "wss"):
            raise ValueError("relay must be ws:// or wss://")
        port = u.port or (443 if u.scheme == "wss" else 80)
        sock = socket.create_connection((u.hostname, port), timeout=timeout)
        if u.scheme == "wss":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=u.hostname)
        self.sock = sock
        key = base64.b64encode(os.urandom(16)).decode()
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        host = u.hostname + (f":{u.port}" if u.port else "")
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Fidelock\r\n\r\n")
        sock.sendall(req.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(4096)
            if not chunk:
                raise IOError("relay closed the connection")
            head += chunk
            if len(head) > 65536:
                raise IOError("bad relay handshake")
        head, _, self.buf = head.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        if " 101 " not in lines[0] + " ":
            raise IOError("relay refused the connection: " + lines[0])
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        headers = {l.split(":", 1)[0].strip().lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
        if headers.get("sec-websocket-accept") != accept:
            raise IOError("relay handshake failed")

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise IOError("relay closed the connection")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, text):
        data = text.encode("utf-8")
        mask = os.urandom(4)
        n = len(data)
        head = b"\x81" + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536 else bytes([0x80 | 127]) + struct.pack(">Q", n))
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _send_frame(self, opcode, data):
        mask = os.urandom(4)
        self.sock.sendall(bytes([0x80 | opcode, 0x80 | len(data)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self, timeout):
        self.sock.settimeout(timeout)
        message = b""
        while True:
            b1, b2 = self._read(2)
            opcode, n = b1 & 0x0F, b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            if n > 16 * 1024 * 1024:
                raise IOError("relay message too large")
            mask = self._read(4) if b2 & 0x80 else None
            data = self._read(n)
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x9:
                self._send_frame(0xA, data[:125])
                continue
            if opcode == 0x8:
                raise IOError("relay closed the connection")
            if opcode in (0x1, 0x0, 0x2):
                message += data
                if b1 & 0x80:
                    return message.decode("utf-8")

    def close(self):
        try:
            self._send_frame(0x8, b"")
            self.sock.close()
        except OSError:
            pass


# ---------- NWC ----------
def parse_nwc_uri(uri):
    m = re.match(r"^nostr\+walletconnect://([0-9a-fA-F]{64})\?(.+)$", uri.strip())
    if not m:
        raise ValueError("This is not a Nostr Wallet Connect link. It starts with nostr+walletconnect://")
    q = urllib.parse.parse_qs(m.group(2))
    relays = [r.strip() for r in q.get("relay", []) if re.match(r"^wss?://", r.strip())]
    secret = (q.get("secret", [""])[0]).strip().lower()
    if not relays:
        raise ValueError("The connection link has no relay.")
    if not re.fullmatch(r"[0-9a-f]{64}", secret) or not is_valid_private_key(bytes.fromhex(secret)):
        raise ValueError("The connection link has an invalid secret.")
    return {"wallet_pubkey": m.group(1).lower(), "relays": relays, "secret": secret, "lud16": (q.get("lud16") or [None])[0]}


class NwcError(Exception):
    pass


class NwcClient:
    def __init__(self, uri):
        self.conn = parse_nwc_uri(uri)
        self.priv = bytes.fromhex(self.conn["secret"])
        self.pubkey = schnorr_public_key(self.priv).hex()
        self.wallet_x = bytes.fromhex(self.conn["wallet_pubkey"])
        self.ck = nip44_conversation_key(self.priv, self.wallet_x)
        self.encryption = None

    def _connect(self):
        last = None
        for url in self.conn["relays"]:
            try:
                return WebSocket(url)
            except (OSError, ValueError) as e:
                last = e
        raise IOError(f"Could not reach the Lightning relay: {last}")

    def _wait(self, ws, sub, deadline, on_event):
        while time.time() < deadline:
            try:
                raw = ws.recv(max(0.5, deadline - time.time()))
            except socket.timeout:
                break
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(msg, list) or len(msg) < 2 or msg[1] != sub:
                continue
            if msg[0] == "EVENT" and len(msg) > 2 and verify_event(msg[2]) and msg[2]["pubkey"] == self.conn["wallet_pubkey"]:
                r = on_event(msg[2])
                if r is not None:
                    return r
            elif msg[0] == "EOSE" and on_event is self._info_handler:
                return None
            elif msg[0] == "CLOSED":
                raise NwcError("The relay refused the request: " + str(msg[2:] if len(msg) > 2 else ""))
        raise NwcError("The Lightning wallet did not answer in time.")

    def _info_handler(self, ev):
        return ev

    def _detect(self, ws):
        if self.encryption:
            return self.encryption
        enc = "nip04"
        sub = "fi" + os.urandom(4).hex()
        ws.send(json.dumps(["REQ", sub, {"kinds": [13194], "authors": [self.conn["wallet_pubkey"]], "limit": 1}]))
        try:
            info = self._wait(ws, sub, time.time() + 8, self._info_handler)
        except NwcError:
            info = None
        ws.send(json.dumps(["CLOSE", sub]))
        if info:
            for t in info.get("tags", []):
                if t and t[0] == "encryption" and len(t) > 1 and "nip44_v2" in t[1].split(" "):
                    enc = "nip44_v2"
        self.encryption = enc
        return enc

    def call(self, method, params=None, timeout=30):
        ws = self._connect()
        try:
            enc = self._detect(ws)
            body = json.dumps({"method": method, "params": params or {}})
            content = nip44_encrypt(body, self.ck) if enc == "nip44_v2" else nip04_encrypt(body, self.priv, self.wallet_x)
            tags = [["p", self.conn["wallet_pubkey"]]] + ([["encryption", "nip44_v2"]] if enc == "nip44_v2" else [])
            ev = sign_event({"kind": 23194, "created_at": int(time.time()), "tags": tags, "content": content}, self.priv)
            sub = "fl" + os.urandom(4).hex()
            ws.send(json.dumps(["REQ", sub, {"kinds": [23195], "authors": [self.conn["wallet_pubkey"]], "#e": [ev["id"]]}]))
            ws.send(json.dumps(["EVENT", ev]))

            def handle(rev):
                if not any(t[:2] == ["e", ev["id"]] for t in rev.get("tags", [])):
                    return None
                c = rev["content"]
                text = nip04_decrypt(c, self.priv, self.wallet_x) if "?iv=" in c else nip44_decrypt(c, self.ck)
                return json.loads(text)
            res = self._wait(ws, sub, time.time() + timeout, handle)
        finally:
            ws.close()
        if res.get("error"):
            err = res["error"]
            raise NwcError(err.get("message") or err.get("code") or "Lightning error")
        if res.get("result_type") and res["result_type"] != method:
            raise NwcError("Unexpected reply from the Lightning wallet.")
        return res.get("result") or {}

    def get_balance(self):
        return int(self.call("get_balance")["balance"]) // 1000

    def make_invoice(self, sats, description=""):
        return self.call("make_invoice", {"amount": sats * 1000, "description": description})

    def pay_invoice(self, invoice, amount_sats=None):
        p = {"invoice": invoice}
        if amount_sats:
            p["amount"] = amount_sats * 1000
        return self.call("pay_invoice", p, timeout=90)

    def list_transactions(self, limit=20):
        return self.call("list_transactions", {"limit": limit}).get("transactions", [])


# ---------- BOLT11 ----------
_PREFIXES = {"bc": "mainnet", "tb": "testnet", "tbs": "signet", "bcrt": "regtest"}


def looks_like_invoice(s):
    return re.match(r"^(lightning:)?ln(bcrt|tbs|tb|bc)[0-9a-z]*1[0-9a-z]+$", s.strip(), re.I) is not None


def looks_like_lightning_address(s):
    return re.match(r"^[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}$", s.strip(), re.I) is not None


def _words_int(words):
    n = 0
    for w in words:
        n = n * 32 + w
    return n


def decode_invoice(invoice):
    s = re.sub(r"^lightning:", "", invoice.strip(), flags=re.I).lower()
    hrp, words, _ = bech32_decode(s, limit=10 ** 6)
    m = re.match(r"^ln(bcrt|tbs|tb|bc)(\d+)?([munp])?$", hrp)
    if not m:
        raise ValueError("This is not a Lightning invoice.")
    amount_msat = None
    if m.group(2):
        n = int(m.group(2))
        mult = m.group(3)
        if mult is None:
            amount_msat = n * 100_000_000_000
        elif mult == "p":
            if n % 10:
                raise ValueError("Invalid invoice amount.")
            amount_msat = n // 10
        else:
            amount_msat = n * {"m": 100_000_000, "u": 100_000, "n": 100}[mult]
    elif m.group(3):
        raise ValueError("Invalid invoice amount.")
    if len(words) < 7 + 104:
        raise ValueError("This invoice is too short.")
    ts = _words_int(words[:7])
    tagged = words[7:-104]
    out = {"network": _PREFIXES[m.group(1)], "amount_msat": amount_msat, "timestamp": ts, "expiry": 3600,
           "description": "", "payment_hash": None, "payee": None}
    i = 0
    while i + 3 <= len(tagged):
        t, ln = tagged[i], tagged[i + 1] * 32 + tagged[i + 2]
        data = tagged[i + 3:i + 3 + ln]
        i += 3 + ln
        if len(data) != ln:
            raise ValueError("This invoice is damaged.")
        raw = bytes(convert_bits(data, 5, 8, True))[:ln * 5 // 8]
        if t == 1 and ln == 52:
            out["payment_hash"] = raw.hex()
        elif t == 13:
            out["description"] = raw.decode("utf-8", errors="replace")
        elif t == 6:
            out["expiry"] = _words_int(data)
        elif t == 19 and ln == 53:
            out["payee"] = raw.hex()
    if not out["payment_hash"]:
        raise ValueError("This invoice has no payment hash.")
    out["expires_at"] = ts + out["expiry"]
    out["expired"] = time.time() > out["expires_at"]
    out["amount_sats"] = None if amount_msat is None else amount_msat // 1000
    return out


def invoice_from_lightning_address(address, sats, comment=""):
    name, domain = address.strip().lower().split("@")

    def get(url):
        req = urllib.request.Request(url, headers={"User-Agent": "Fidelock"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())
    meta = get(f"https://{domain}/.well-known/lnurlp/{urllib.parse.quote(name)}")
    if meta.get("status") == "ERROR":
        raise ValueError(meta.get("reason") or "The Lightning address was refused.")
    if meta.get("tag") != "payRequest" or not isinstance(meta.get("callback"), str):
        raise ValueError("This Lightning address does not accept payments.")
    msat = sats * 1000
    if not meta["minSendable"] <= msat <= meta["maxSendable"]:
        raise ValueError(f"This address accepts {format_btc(-(-meta['minSendable'] // 1000))} to {format_btc(meta['maxSendable'] // 1000)}.")
    cb = urllib.parse.urlparse(meta["callback"])
    if cb.scheme != "https":
        raise ValueError("The Lightning address uses an insecure callback.")
    q = urllib.parse.parse_qsl(cb.query) + [("amount", str(msat))]
    if comment and meta.get("commentAllowed"):
        q.append(("comment", comment[:int(meta["commentAllowed"])]))
    res = get(urllib.parse.urlunparse(cb._replace(query=urllib.parse.urlencode(q))))
    if res.get("status") == "ERROR":
        raise ValueError(res.get("reason") or "The Lightning address refused the payment.")
    if decode_invoice(res["pr"])["amount_msat"] != msat:
        raise ValueError("The invoice from this address has the wrong amount. Payment stopped.")
    return res["pr"]
