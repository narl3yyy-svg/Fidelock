"""Native SegWit (P2WPKH) transactions: coin selection, BIP143 signing, serialization."""

import math
import struct

from .crypto import sha256d, hash160, equal
from .secp256k1 import ecdsa_sign, ecdsa_verify, signature_to_der, get_public_key
from .encoding import p2wpkh_script

SEQUENCE_RBF = 0xFFFFFFFD
MIN_FEE_RATE = 0.1  # sat/vB, the network's minimum relay rate
MAX_FEE_RATE = 1000
CHANGE_DUST = 546
_DUST = {"p2pkh": 546, "p2sh": 540, "p2wpkh": 294, "p2wsh": 330, "p2tr": 330, "witness": 330}


def format_btc(sats):
    """Whole sats as BTC with 8 decimals (exact integer math)."""
    v = abs(sats)
    return f"{'-' if sats < 0 else ''}{v // 100_000_000}.{v % 100_000_000:08d} BTC"


def dust_limit(kind):
    return _DUST.get(kind, 546)


def varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    raise ValueError("varint too large")


def _outputs(outputs):
    return b"".join(struct.pack("<Q", o["value"]) + varint(len(o["script"])) + o["script"] for o in outputs)


def serialize(tx, witness=True):
    segwit = witness and any(i.get("witness") for i in tx["inputs"])
    out = struct.pack("<I", tx["version"])
    if segwit:
        out += b"\x00\x01"
    out += varint(len(tx["inputs"]))
    for i in tx["inputs"]:
        ss = i.get("script_sig", b"")
        out += bytes.fromhex(i["txid"])[::-1] + struct.pack("<I", i["vout"]) + varint(len(ss)) + ss + struct.pack("<I", i["sequence"])
    out += varint(len(tx["outputs"])) + _outputs(tx["outputs"])
    if segwit:
        for i in tx["inputs"]:
            w = i.get("witness") or []
            out += varint(len(w)) + b"".join(varint(len(item)) + item for item in w)
    return out + struct.pack("<I", tx["locktime"])


def txid(tx):
    return sha256d(serialize(tx, False))[::-1].hex()


def sighash_segwit_v0(tx, index, script_code, value, hash_type=1):
    hp = sha256d(b"".join(bytes.fromhex(i["txid"])[::-1] + struct.pack("<I", i["vout"]) for i in tx["inputs"]))
    hs = sha256d(b"".join(struct.pack("<I", i["sequence"]) for i in tx["inputs"]))
    ho = sha256d(_outputs(tx["outputs"]))
    inp = tx["inputs"][index]
    return sha256d(struct.pack("<I", tx["version"]) + hp + hs + bytes.fromhex(inp["txid"])[::-1] + struct.pack("<I", inp["vout"])
                   + script_code + struct.pack("<Q", value) + struct.pack("<I", inp["sequence"]) + ho
                   + struct.pack("<I", tx["locktime"]) + struct.pack("<I", hash_type))


def p2wpkh_script_code(pubkey):
    return b"\x19\x76\xa9\x14" + hash160(pubkey) + b"\x88\xac"


def estimate_vsize(n_inputs, output_scripts):
    base = 4 + len(varint(n_inputs)) + n_inputs * 41 + len(varint(len(output_scripts))) + 4
    base += sum(8 + len(varint(len(s))) + len(s) for s in output_scripts)
    witness = 2 + n_inputs * (1 + 1 + 72 + 1 + 33)
    return math.ceil((base * 4 + witness) / 4)


def _check_amount(v, what):
    if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
        raise ValueError(f"{what} must be above zero")


def build_transaction(utxos, recipient, fee_rate, change_script, send_max=False, locktime=0):
    """utxos: [{txid, vout, value, confirmed, pubkey, path}]; recipient: {script, type, value}"""
    if not (MIN_FEE_RATE <= fee_rate <= MAX_FEE_RATE):
        raise ValueError(f"Fee rate must be between {MIN_FEE_RATE} and {MAX_FEE_RATE} sat/vB.")
    if not utxos:
        raise ValueError("There are no coins to spend.")
    for u in utxos:
        _check_amount(u["value"], "coin value")
    dust = dust_limit(recipient["type"])
    ordered = sorted(utxos, key=lambda u: (not u["confirmed"], -u["value"]))
    if send_max:
        selected = ordered
        total = sum(u["value"] for u in selected)
        fee = math.ceil(estimate_vsize(len(selected), [recipient["script"]]) * fee_rate)
        amount = total - fee
        if amount < dust:
            raise ValueError("The balance is too small to cover the network fee.")
        outputs = [{"script": recipient["script"], "value": amount}]
    else:
        _check_amount(recipient["value"], "Amount")
        if recipient["value"] < dust:
            raise ValueError(f"The amount is below the network minimum of {format_btc(dust)}.")
        selected, total, outputs = [], 0, None
        for u in ordered:
            selected.append(u)
            total += u["value"]
            fee_change = math.ceil(estimate_vsize(len(selected), [recipient["script"], change_script]) * fee_rate)
            fee_plain = math.ceil(estimate_vsize(len(selected), [recipient["script"]]) * fee_rate)
            change = total - recipient["value"] - fee_change
            if change >= CHANGE_DUST:
                outputs = [{"script": recipient["script"], "value": recipient["value"]}, {"script": change_script, "value": change, "change": True}]
                fee = fee_change
                break
            if total - recipient["value"] - fee_plain >= 0:
                outputs = [{"script": recipient["script"], "value": recipient["value"]}]
                fee = total - recipient["value"]
                break
        if outputs is None:
            raise ValueError("Not enough funds to cover the amount and the network fee.")
    inputs = [{"txid": u["txid"], "vout": u["vout"], "sequence": SEQUENCE_RBF, "value": u["value"], "pubkey": u["pubkey"], "path": u["path"]} for u in selected]
    tx = {"version": 2, "inputs": inputs, "outputs": outputs, "locktime": locktime}
    if sum(i["value"] for i in inputs) - sum(o["value"] for o in outputs) != fee:
        raise AssertionError("internal error: fee mismatch")
    return {"tx": tx, "fee": fee, "vsize": estimate_vsize(len(inputs), [o["script"] for o in outputs]), "amount": outputs[0]["value"]}


# ---------- replacing an unconfirmed payment (BIP125 Replace-By-Fee) ----------
# A replacement must pay its whole old fee plus at least this rate for its own size, and a
# higher rate than before. Recent nodes ask for 0.1 sat/vB more; 1 also satisfies older ones.
INCREMENTAL_FEE_RATE = 1


def replacement_fee(vsize, fee_rate, old_fee, old_vsize):
    return max(math.ceil(vsize * fee_rate),
               old_fee + math.ceil(vsize * INCREMENTAL_FEE_RATE),
               math.ceil(vsize * (old_fee / old_vsize + INCREMENTAL_FEE_RATE)))


def build_replacement(inputs, outputs, old_fee, old_vsize, fee_rate, change_script, extra_utxos=(), cancel=False, locktime=0):
    """Replacement for an unconfirmed payment of ours spending the same coins.
    outputs: [{script, value, mine}] with mine 'same' (change), 'other' (our other account) or None.
    Speed up keeps every payment as it was and takes the extra fee from the change (adding a
    coin from extra_utxos if needed); cancel sends all of the coins back to change_script."""
    if not (MIN_FEE_RATE <= fee_rate <= MAX_FEE_RATE):
        raise ValueError(f"Fee rate must be between {MIN_FEE_RATE} and {MAX_FEE_RATE} sat/vB.")
    if not inputs or not outputs:
        raise ValueError("internal error: empty payment")
    if not isinstance(old_fee, int) or old_fee < 0 or not old_vsize > 0:
        raise ValueError("internal error: unknown old fee")
    ins = list(inputs)

    def finish(outs, fee):
        tx_in = [{"txid": u["txid"], "vout": u["vout"], "sequence": SEQUENCE_RBF, "value": u["value"], "pubkey": u["pubkey"], "path": u["path"]} for u in ins]
        tx_out = [{"script": o["script"], "value": o["value"], **({"change": True} if o.get("mine") == "same" else {})} for o in outs]
        if sum(i["value"] for i in tx_in) - sum(o["value"] for o in tx_out) != fee:
            raise AssertionError("internal error: fee mismatch")
        if any(not isinstance(o["value"], int) or o["value"] <= 0 for o in tx_out):
            raise AssertionError("internal error: bad output")
        tx = {"version": 2, "inputs": tx_in, "outputs": tx_out, "locktime": locktime}
        return {"tx": tx, "fee": fee, "vsize": estimate_vsize(len(tx_in), [o["script"] for o in tx_out])}

    if cancel:
        vsize = estimate_vsize(len(ins), [change_script])
        fee = replacement_fee(vsize, fee_rate, old_fee, old_vsize)
        value = sum(u["value"] for u in ins) - fee
        if value < CHANGE_DUST:
            raise ValueError("These coins are too small to pay the fee needed to cancel this payment.")
        return finish([{"script": change_script, "value": value, "mine": "same"}], fee)

    extras = sorted(extra_utxos, key=lambda u: (not u["confirmed"], -u["value"]))
    for added in range(len(extras) + 1):
        if added:
            ins.append(extras[added - 1])
        outs = [dict(o) for o in outputs]
        a = next((j for j, o in enumerate(outs) if o.get("mine") == "same"), -1)
        if a < 0:
            a = next((j for j, o in enumerate(outs) if o.get("mine") == "other"), -1)
        if a < 0 and added:
            outs.append({"script": change_script, "value": 0, "mine": "same"})
            a = len(outs) - 1
        if a < 0:
            continue
        in_total = sum(u["value"] for u in ins)
        others = sum(o["value"] for o in outs) - outs[a]["value"]
        fee = replacement_fee(estimate_vsize(len(ins), [o["script"] for o in outs]), fee_rate, old_fee, old_vsize)
        left = in_total - others - fee
        if left >= CHANGE_DUST:
            outs[a]["value"] = left
            return finish(outs, fee)
        if outs[a].get("mine") == "same" and len(outs) > 1:
            rest = [o for j, o in enumerate(outs) if j != a]
            fee2 = in_total - sum(o["value"] for o in rest)
            if fee2 >= replacement_fee(estimate_vsize(len(ins), [o["script"] for o in rest]), fee_rate, old_fee, old_vsize):
                return finish(rest, fee2)
    raise ValueError("Not enough coins in this account to pay the higher fee." if extras else
                     "There are no other coins in this account to pay the higher fee. You can cancel the payment instead, or add coins and try again.")


def _parse_der(d):
    if len(d) < 9 or d[0] != 0x30 or d[1] != len(d) - 3 or d[-1] != 1:
        return None
    o = 2
    vals = []
    for _ in range(2):
        if d[o] != 0x02:
            return None
        ln = d[o + 1]
        vals.append(int.from_bytes(d[o + 2:o + 2 + ln], "big"))
        o += 2 + ln
    return tuple(vals) if o == len(d) - 1 else None


def verify_input_signature(tx, index):
    """Checks the signature of a P2WPKH input whose witness is [signature, public key]."""
    inp = tx["inputs"][index]
    w = inp.get("witness")
    if not w or len(w) != 2 or len(w[1]) != 33 or not isinstance(inp.get("value"), int):
        return False
    sig = _parse_der(w[0])
    return sig is not None and ecdsa_verify(sig, sighash_segwit_v0(tx, index, p2wpkh_script_code(w[1]), inp["value"]), w[1])


def sign_transaction(tx, get_private_key):
    for idx, inp in enumerate(tx["inputs"]):
        priv = get_private_key(inp)
        pub = get_public_key(priv)
        if not equal(pub, inp["pubkey"]):
            raise AssertionError("internal error: key does not match coin")
        h = sighash_segwit_v0(tx, idx, p2wpkh_script_code(pub), inp["value"])
        sig = ecdsa_sign(h, priv)
        if not ecdsa_verify(sig, h, pub):
            raise AssertionError("internal error: signature check failed")
        inp["witness"] = [signature_to_der(sig) + b"\x01", pub]
    for idx, inp in enumerate(tx["inputs"]):
        h = sighash_segwit_v0(tx, idx, p2wpkh_script_code(inp["pubkey"]), inp["value"])
        sig = _parse_der(inp["witness"][0])
        if sig is None or p2wpkh_script(inp["witness"][1]) != p2wpkh_script(inp["pubkey"]) or not ecdsa_verify(sig, h, inp["pubkey"]):
            raise AssertionError("internal error: final signature check failed")
    raw = serialize(tx, True)
    return {"hex": raw.hex(), "txid": txid(tx), "vsize": math.ceil((len(serialize(tx, False)) * 3 + len(raw)) / 4)}
