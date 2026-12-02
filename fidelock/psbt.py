"""Partially Signed Bitcoin Transactions (BIP174, version 0), used to sign cold vault
payments on a computer that is never online. Standard library only.

Same format and rules as web/js/core/psbt.js: per input, the coin (WITNESS_UTXO) and its
key (BIP32_DERIVATION); per output, the key when it comes back to this wallet; the
signer adds FINAL_SCRIPTWITNESS. Key origins use the account key's fingerprint and the
chain/index path below it."""

import base64
import struct

from .tx import varint, serialize, txid as txid_of

MAGIC = b"psbt\xff"
GLOBAL_UNSIGNED_TX = 0x00
IN_WITNESS_UTXO = 0x01
IN_BIP32_DERIVATION = 0x06
IN_FINAL_SCRIPTWITNESS = 0x08
OUT_BIP32_DERIVATION = 0x02
MAX_SIZE = 1_000_000
KEY_SIZES = {
    "global": {0x00: (1,), 0x01: (79,), 0xFB: (1,)},
    "input": {0x00: (1,), 0x01: (1,), 0x02: (34, 66), 0x03: (1,), 0x04: (1,), 0x05: (1,), 0x06: (34, 66), 0x07: (1,), 0x08: (1,)},
    "output": {0x00: (1,), 0x01: (1,), 0x02: (34, 66)},
}


class PsbtError(ValueError):
    pass


def _bad(msg):
    return PsbtError(f"This is not a valid payment file ({msg}).")


class _Reader:
    def __init__(self, b):
        self.b, self.o = b, 0

    def bytes(self, n):
        if self.o + n > len(self.b):
            raise _bad("it ends too early")
        r = self.b[self.o:self.o + n]
        self.o += n
        return r

    def byte(self):
        return self.bytes(1)[0]

    def u32(self):
        return struct.unpack("<I", self.bytes(4))[0]

    def u64(self):
        v = struct.unpack("<Q", self.bytes(8))[0]
        if v > 2_100_000_000_000_000:
            raise _bad("an amount is too large")
        return v

    def varint(self):
        n = self.byte()
        if n < 0xFD:
            return n
        if n == 0xFD:
            return struct.unpack("<H", self.bytes(2))[0]
        if n == 0xFE:
            return self.u32()
        raise _bad("a length is too large")

    def varbytes(self):
        return self.bytes(self.varint())

    @property
    def done(self):
        return self.o == len(self.b)


def _parse_unsigned_tx(b):
    r = _Reader(b)
    version = r.u32()
    n_in = r.varint()
    if n_in == 0:
        raise _bad("the transaction has no inputs (or has witness data)")
    inputs = []
    for _ in range(n_in):
        txid = r.bytes(32)[::-1].hex()
        vout = r.u32()
        if r.varbytes():
            raise _bad("an input already has a script")
        inputs.append({"txid": txid, "vout": vout, "sequence": r.u32()})
    n_out = r.varint()
    if n_out == 0:
        raise _bad("the transaction has no outputs")
    outputs = []
    for _ in range(n_out):
        value = r.u64()
        outputs.append({"value": value, "script": r.varbytes()})
    locktime = r.u32()
    if not r.done:
        raise _bad("extra data after the transaction")
    return {"version": version, "inputs": inputs, "outputs": outputs, "locktime": locktime}


def _read_map(r, scope):
    entries, seen = [], set()
    while True:
        key = r.varbytes()
        if not key:
            return entries
        sizes = KEY_SIZES[scope].get(key[0])
        if sizes and len(key) not in sizes:
            raise _bad("a field has the wrong size")
        if key in seen:
            raise _bad("a field appears twice")
        seen.add(key)
        entries.append((key, r.varbytes()))


def _read_derivation(key, value):
    if len(value) < 4 or (len(value) - 4) % 4:
        raise _bad("a key origin is malformed")
    path = [struct.unpack("<I", value[o:o + 4])[0] for o in range(4, len(value), 4)]
    return {"pubkey": key[1:], "fingerprint": value[:4], "path": path}


def _read_witness(value):
    r = _Reader(value)
    items = [r.varbytes() for _ in range(r.varint())]
    if not r.done:
        raise _bad("a signature is malformed")
    return items


def decode_psbt(data):
    """Accepts a binary .psbt file, or the same as base64 text."""
    b = bytes(data)
    if len(b) > MAX_SIZE:
        raise _bad("it is too large")
    if b[:7] == b"cHNidP8":
        try:
            b = base64.b64decode(b.strip(), validate=True)
        except ValueError:
            raise _bad("the base64 text is damaged")
    if not b.startswith(MAGIC):
        raise PsbtError("This is not a payment file (.psbt).")
    r = _Reader(b)
    r.bytes(5)
    glob = _read_map(r, "global")
    tx_entry = next((v for k, v in glob if k == bytes([GLOBAL_UNSIGNED_TX])), None)
    if tx_entry is None:
        raise _bad("the transaction is missing")
    tx = _parse_unsigned_tx(tx_entry)
    inputs = []
    for _ in tx["inputs"]:
        inp = {"utxo": None, "derivations": [], "final_witness": None, "unknown": []}
        for k, v in _read_map(r, "input"):
            if k == bytes([IN_WITNESS_UTXO]):
                vr = _Reader(v)
                value = vr.u64()
                script = vr.varbytes()
                if not vr.done:
                    raise _bad("a coin is malformed")
                inp["utxo"] = {"value": value, "script": script}
            elif k[0] == IN_BIP32_DERIVATION:
                inp["derivations"].append(_read_derivation(k, v))
            elif k == bytes([IN_FINAL_SCRIPTWITNESS]):
                inp["final_witness"] = _read_witness(v)
            else:
                inp["unknown"].append((k, v))
        inputs.append(inp)
    outputs = []
    for _ in tx["outputs"]:
        out = {"derivations": [], "unknown": []}
        for k, v in _read_map(r, "output"):
            if k[0] == OUT_BIP32_DERIVATION:
                out["derivations"].append(_read_derivation(k, v))
            else:
                out["unknown"].append((k, v))
        outputs.append(out)
    if not r.done:
        raise _bad("extra data at the end")
    return {"tx": tx, "inputs": inputs, "outputs": outputs,
            "global_unknown": [(k, v) for k, v in glob if k != bytes([GLOBAL_UNSIGNED_TX])]}


def _entry(key, value):
    return varint(len(key)) + key + varint(len(value)) + value


def _derivation_entry(kind, d):
    return _entry(bytes([kind]) + d["pubkey"], d["fingerprint"] + b"".join(struct.pack("<I", x) for x in d["path"]))


def encode_psbt(p):
    if len(p["inputs"]) != len(p["tx"]["inputs"]) or len(p["outputs"]) != len(p["tx"]["outputs"]):
        raise AssertionError("internal error: payment file shape")
    tx = p["tx"]
    unsigned = serialize({"version": tx["version"], "locktime": tx["locktime"], "outputs": tx["outputs"],
                          "inputs": [{"txid": i["txid"], "vout": i["vout"], "sequence": i["sequence"]} for i in tx["inputs"]]}, False)
    parts = [MAGIC, _entry(bytes([GLOBAL_UNSIGNED_TX]), unsigned)] + [_entry(k, v) for k, v in p.get("global_unknown", [])] + [b"\x00"]
    for inp in p["inputs"]:
        if inp.get("utxo"):
            u = inp["utxo"]
            parts.append(_entry(bytes([IN_WITNESS_UTXO]), struct.pack("<Q", u["value"]) + varint(len(u["script"])) + u["script"]))
        parts += [_derivation_entry(IN_BIP32_DERIVATION, d) for d in inp["derivations"]]
        if inp.get("final_witness"):
            w = inp["final_witness"]
            parts.append(_entry(bytes([IN_FINAL_SCRIPTWITNESS]), varint(len(w)) + b"".join(varint(len(x)) + x for x in w)))
        parts += [_entry(k, v) for k, v in inp.get("unknown", [])]
        parts.append(b"\x00")
    for out in p["outputs"]:
        parts += [_derivation_entry(OUT_BIP32_DERIVATION, d) for d in out["derivations"]]
        parts += [_entry(k, v) for k, v in out.get("unknown", [])]
        parts.append(b"\x00")
    return b"".join(parts)


def is_signed(p):
    return all(i.get("final_witness") for i in p["inputs"])


def psbt_txid(p):
    return txid_of(p["tx"])


def extract_transaction(p):
    """The finished transaction from a fully signed payment file."""
    if not is_signed(p):
        raise PsbtError("This payment file is not signed yet. Sign it on your offline computer first.")
    tx = dict(p["tx"])
    tx["inputs"] = [{**i, "value": (p["inputs"][n]["utxo"] or {}).get("value"), "witness": p["inputs"][n]["final_witness"]}
                    for n, i in enumerate(p["tx"]["inputs"])]
    raw = serialize(tx, True)
    base = len(serialize(tx, False))
    return {"tx": tx, "hex": raw.hex(), "txid": txid_of(tx), "vsize": -(-(base * 3 + len(raw)) // 4)}
