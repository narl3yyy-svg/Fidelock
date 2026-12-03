"""Fidelock Python core tests. Run: python3 tests/test_py.py [--cross DIR]

Checks every primitive against official test vectors and OpenSSL (through the
`openssl` command when present), runs the wallet against a simulated chain, and with
--cross DIR opens a wallet written by the JavaScript app (see tests/run_all.sh).
"""

import base64
import json
import math
import os
import subprocess
import sys
import tempfile
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from fidelock import crypto as C  # noqa: E402
from fidelock import secp256k1 as S  # noqa: E402
from fidelock import encoding as E  # noqa: E402
from fidelock import bip32 as K  # noqa: E402
from fidelock import tx as T  # noqa: E402
from fidelock import walletfile as W  # noqa: E402
from fidelock import engine as G  # noqa: E402
from fidelock import psbt as PS  # noqa: E402
from fidelock import notes as NT  # noqa: E402

V = json.load(open(os.path.join(HERE, "vectors.json"), encoding="utf-8"))
bx = bytes.fromhex
results, passed, failed = [], 0, 0


def test(fn):
    global passed, failed
    try:
        fn()
        passed += 1
        results.append("  ok   " + fn.__name__)
    except Exception:
        failed += 1
        results.append("  FAIL " + fn.__name__ + "\n" + traceback.format_exc())
    return fn


def eq(a, b, msg=""):
    if a != b:
        raise AssertionError(f"{msg} expected {b!r} got {a!r}")


def raises(fn, text=None):
    try:
        fn()
    except Exception as e:
        if text and text not in str(e):
            raise AssertionError("wrong error: " + str(e))
        return
    raise AssertionError("expected an error")


def have_openssl():
    try:
        subprocess.run(["openssl", "version"], capture_output=True, check=True)
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


@test
def ripemd160_pure_matches_hashlib():
    for n in (0, 1, 55, 56, 64, 100, 1000):
        m = os.urandom(n)
        try:
            ref = __import__("hashlib").new("ripemd160", m).hexdigest()
        except ValueError:
            return  # OpenSSL without RIPEMD-160; the pure version is then the only one
        eq(C.ripemd160_pure(m).hex(), ref)
    eq(C.ripemd160_pure(b"abc").hex(), "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", "known vector")


@test
def rfc6979_vector():
    r, s = S.ecdsa_sign(C.sha256(V["rfc6979"]["message"].encode()), bx(V["rfc6979"]["priv"]))
    eq(format(r, "x"), V["rfc6979"]["r"]); eq(format(s, "x"), V["rfc6979"]["s"])


@test
def ecdsa_verified_by_openssl():
    if not have_openssl():
        return
    with tempfile.TemporaryDirectory() as d:
        for _ in range(5):
            priv = os.urandom(32)
            pub = S.get_public_key(priv)
            msg = os.urandom(50)
            der = S.signature_to_der(S.ecdsa_sign(C.sha256(msg), priv))
            # SubjectPublicKeyInfo DER for a compressed secp256k1 key
            spki = bx("3036301006072a8648ce3d020106052b8104000a032200") + pub
            pem = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(spki).decode() + "\n-----END PUBLIC KEY-----\n"
            for name, data in (("pub.pem", pem.encode()), ("msg", msg), ("sig", der)):
                open(os.path.join(d, name), "wb").write(data)
            r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", os.path.join(d, "pub.pem"), "-signature", os.path.join(d, "sig"), os.path.join(d, "msg")], capture_output=True)
            eq(r.stdout.strip(), b"Verified OK", "openssl verify")


@test
def bip32_bip84_vectors():
    m1 = K.from_seed(bx(V["bip32"]["seed"]))
    eq(K.serialize(m1, 0x0488ADE4, True), V["bip32"]["m"])
    eq(K.serialize(K.derive_path(m1, "m/0'"), 0x0488B21E, False), V["bip32"]["m_0h_pub"])
    b = V["bip84"]
    root = K.from_seed(bx(b["seed"]))
    eq(K.serialize(root, 0x04B2430C, True), b["rootpriv"]); eq(K.serialize(root, 0x04B24746, False), b["rootpub"])
    acct = K.derive_path(root, "m/84'/0'/0'")
    eq(K.serialize(acct, 0x04B2430C, True), b["acctpriv"]); eq(K.serialize(acct, 0x04B24746, False), b["acctpub"])
    net = E.NETWORKS["mainnet"]
    for name, chain, idx in (("receive0", 0, 0), ("receive1", 0, 1), ("change0", 1, 0)):
        pubn = K.derive_child(K.derive_child(K.neuter(acct), chain), idx)
        privn = K.derive_child(K.derive_child(acct, chain), idx)
        eq(pubn.public_key.hex(), b[name][0]); eq(E.p2wpkh_address(pubn.public_key, net), b[name][1])
        eq(E.base58check_encode(b"\x80" + privn.private_key + b"\x01"), b[name][2])


@test
def address_parsing():
    net = E.NETWORKS["mainnet"]
    for a, t in V["addresses"]["valid"]:
        eq(E.address_to_script(a, net)[1], t, a)
    for a in V["addresses"]["invalid"]:
        assert not E.is_valid_address(a, net), a


@test
def chacha_vectors():
    h = V["hchacha20"]
    eq(C.hchacha20(bx(h["key"]), bx(h["nonce"])).hex(), h["out"])
    x = V["xchacha20poly1305"]
    eq(C.xchacha20poly1305_seal(bx(x["key"]), bx(x["nonce"]), bx(x["plaintext"]), bx(x["aad"])).hex(), x["sealed"])
    eq(C.xchacha20poly1305_open(bx(x["key"]), bx(x["nonce"]), bx(x["sealed"]), bx(x["aad"])).hex(), x["plaintext"])
    bad = bytearray(bx(x["sealed"])); bad[0] ^= 1
    raises(lambda: C.xchacha20poly1305_open(bx(x["key"]), bx(x["nonce"]), bytes(bad), bx(x["aad"])))


@test
def bip143_vector():
    v = V["bip143"]
    tx = {"version": 1, "locktime": v["locktime"], "inputs": [{"txid": t, "vout": o, "sequence": s} for t, o, s in v["inputs"]],
          "outputs": [{"value": val, "script": bx(sc)} for val, sc in v["outputs"]]}
    eq(T.serialize(tx, False).hex(), v["unsigned"])
    pub = S.get_public_key(bx(v["priv"]))
    eq(T.p2wpkh_script_code(pub).hex(), v["scriptCode"])
    h = T.sighash_segwit_v0(tx, 1, T.p2wpkh_script_code(pub), v["value"])
    eq(h.hex(), v["sighash"])
    eq(S.signature_to_der(S.ecdsa_sign(h, bx(v["priv"]))).hex(), v["der"])


@test
def coin_selection_and_signing():
    import random
    for trial in range(15):
        rate = [0.1, 0.5, 1.3, 2.7][trial % 4] if trial % 3 == 0 else 1 + trial
        keys = [os.urandom(32) for _ in range(1 + trial % 4)]
        utxos = [{"txid": os.urandom(32).hex(), "vout": i, "value": random.randint(1000, 400000), "confirmed": True,
                  "pubkey": S.get_public_key(k), "path": (0, i)} for i, k in enumerate(keys)]
        total = sum(u["value"] for u in utxos)
        rec = {"script": E.p2wpkh_script(S.get_public_key(os.urandom(32))), "type": "p2wpkh", "value": max(294, int(total * random.random() * 0.9))}
        try:
            b = T.build_transaction(utxos, rec, rate, E.p2wpkh_script(S.get_public_key(os.urandom(32))), trial % 5 == 0)
        except ValueError:
            continue
        signed = T.sign_transaction(b["tx"], lambda i: keys[i["path"][1]])
        assert signed["vsize"] <= b["vsize"]
        eq(sum(i["value"] for i in b["tx"]["inputs"]) - sum(o["value"] for o in b["tx"]["outputs"]), b["fee"])
        assert b["fee"] >= math.ceil(signed["vsize"] * rate - 1e-9)


WALLET = {}


@test
def wallet_create_unlock_vault():
    text, mat = W.make_keyfile()
    f = W.create_wallet("signet", "live password 1", "vault password 2", mat, iterations=100000)
    f = W.parse_wallet_file(W.serialize_wallet_file(f))
    live = W.unlock_live(f, "live password 1")
    raises(lambda: W.unlock_live(f, "wrong password"), "Wrong password")
    W.unlock_vault(f, live, "vault password 2", mat)
    raises(lambda: W.unlock_vault(f, live, "vault password 2", W.make_keyfile()[1]), "not the key file")
    raises(lambda: W.unlock_vault(f, live, "nope nope nope", mat), "Wrong password for the vault")
    eq(W.keyfile_material(text.replace("\n", "\r\n").encode()), mat, "CRLF key file")
    WALLET.update(f=f, mat=mat, live=live)


@test
def public_keys_refused_and_btc_amounts():
    for pub in [b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPwTVgtylF4zN0hInZLKozqTw6+UeqkEVvzKnmDJnslp me@pc\n",
                b"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n"]:
        raises(lambda: W.new_keyfile_material(pub), "public key")
    raises(lambda: W.new_keyfile_material(os.urandom(64), "id_ed25519.pub"), "public key")
    priv = b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n"
    eq(W.new_keyfile_material(priv, "id_ed25519"), W.keyfile_material(priv))
    from fidelock.cli import parse_amount, sats, Fail
    eq(parse_amount("0.0005"), 50000); eq(parse_amount("1"), 100_000_000); eq(parse_amount(".5btc"), 50_000_000)
    eq(parse_amount("max"), None); eq(sats(294), "0.00000294 BTC"); eq(sats(-150_000_000), "-1.50000000 BTC")
    for bad in ("0", "0.000000001", "abc", "1.2.3", ""):
        raises(lambda: parse_amount(bad))
    eq(T.format_btc(2_100_000_000_000_000), "21000000.00000000 BTC")


@test
def usd_formatting():
    from fidelock.price import format_usd
    eq(format_usd(4000, 59930), "$2.40"); eq(format_usd(10, 59930), "<$0.01"); eq(format_usd(0, 59930), "$0.00")
    eq(format_usd(100_000_000, 59930.5), "$59,930.50"); eq(format_usd(-150_000_000, 60000), "-$90,000.00")


@test
def fee_rates_follow_mempool():
    from fidelock import esplora as ES
    eq(ES.round_fee_rate(0.05), 0.1); eq(ES.round_fee_rate(0.5), 0.5); eq(ES.round_fee_rate(1.04), 1); eq(ES.round_fee_rate(0.125), 0.1); eq(ES.round_fee_rate(0.16), 0.2); eq(ES.round_fee_rate(5000), 1000)

    def fake(rec, est):
        e = ES.Esplora(["http://x"])
        e._fetch_one = lambda base, path, data=None: (200, json.dumps(rec).encode()) if rec else (404, b"")
        e.get_json = lambda path: est
        return e
    eq(fake({"fastestFee": 1, "halfHourFee": 0.5, "hourFee": 0.125, "minimumFee": 0.1}, None).fee_rates(), {"fast": 1, "normal": 0.5, "slow": 0.1})
    eq(fake({"fastestFee": 2, "halfHourFee": 3, "hourFee": 4}, None).fee_rates(), {"fast": 2, "normal": 2, "slow": 2})
    eq(fake(None, {"1": 8.4, "3": 4.02, "6": 0.7}).fee_rates(), {"fast": 8.4, "normal": 4, "slow": 0.7})


class FakeChain:
    def __init__(self):
        self.addrs, self.txmap, self.sent = {}, {}, []

    def fund(self, address, value, confirmed=True):
        txid = os.urandom(32).hex()
        self.txmap[txid] = {"txid": txid, "fee": 200, "status": {"confirmed": confirmed, "block_time": 1700000000},
                            "vin": [{"prevout": {"scriptpubkey_address": "x", "value": value + 200}}], "vout": [{"scriptpubkey_address": address, "value": value}]}
        e = self.addrs.setdefault(address, {"utxos": [], "txids": []})
        e["utxos"].append({"txid": txid, "vout": 0, "value": value, "status": {"confirmed": confirmed}})
        e["txids"].append(txid)
        return txid

    def address(self, a):
        e = self.addrs.get(a, {"utxos": [], "txids": []})
        conf = sum(u["value"] for u in e["utxos"] if u["status"]["confirmed"])
        pend = sum(u["value"] for u in e["utxos"] if not u["status"]["confirmed"])
        return {"chain_stats": {"tx_count": len(e["txids"]), "funded_txo_sum": conf, "spent_txo_sum": 0},
                "mempool_stats": {"tx_count": 0, "funded_txo_sum": pend, "spent_txo_sum": 0}}

    def utxos(self, a):
        return self.addrs.get(a, {"utxos": []})["utxos"]

    def txs(self, a):
        return [self.txmap[t] for t in self.addrs.get(a, {"txids": []})["txids"]]

    def tip_height(self):
        return 250000

    def broadcast(self, h, txid):
        self.sent.append(h)
        return txid

    def map(self, fn, items):
        return [fn(i) for i in items]

    def pend(self, signed, plan, hrp="tb"):
        """Puts one of our signed payments in the fake mempool; a replacement removes the old one."""
        def addr_of(script):
            return E.encode_segwit(hrp, 0, script[2:])
        if plan.get("replaces"):
            self.txmap.pop(plan["replaces"], None)
            for e in self.addrs.values():
                e["txids"] = [t for t in e["txids"] if t != plan["replaces"]]
                e["utxos"] = [u for u in e["utxos"] if u["txid"] != plan["replaces"]]
        for i in plan["tx"]["inputs"]:
            e = self.addrs.setdefault(addr_of(E.p2wpkh_script(i["pubkey"])), {"utxos": [], "txids": []})
            e["utxos"] = [u for u in e["utxos"] if not (u["txid"] == i["txid"] and u["vout"] == i["vout"])]
        tx = {"txid": signed["txid"], "fee": plan["fee"], "weight": signed["vsize"] * 4, "status": {"confirmed": False},
              "vin": [{"txid": i["txid"], "vout": i["vout"], "sequence": i["sequence"],
                       "prevout": {"scriptpubkey_address": addr_of(E.p2wpkh_script(i["pubkey"])), "value": i["value"]}} for i in plan["tx"]["inputs"]],
              "vout": [{"scriptpubkey": o["script"].hex(), "scriptpubkey_address": addr_of(o["script"]), "value": o["value"]} for o in plan["tx"]["outputs"]]}
        self.txmap[tx["txid"]] = tx
        for a in {v["prevout"]["scriptpubkey_address"] for v in tx["vin"]} | {v["scriptpubkey_address"] for v in tx["vout"]}:
            e = self.addrs.setdefault(a, {"utxos": [], "txids": []})
            if tx["txid"] not in e["txids"]:
                e["txids"].append(tx["txid"])
        for n, o in enumerate(tx["vout"]):
            self.addrs[o["scriptpubkey_address"]]["utxos"].append({"txid": tx["txid"], "vout": n, "value": o["value"], "status": {"confirmed": False}})
        return tx["txid"]


@test
def engine_flow():
    f, mat, live = WALLET["f"], WALLET["mat"], WALLET["live"]
    chain = FakeChain()
    eng = G.Engine(live.net, live.live_seed, live.vault_pub, chain)
    chain.fund(eng.live.key(0, 0)["address"], 150000)
    chain.fund(eng.live.key(0, 15)["address"], 7000)
    chain.fund(eng.vault.key(0, 0)["address"], 900000)
    eng.sync()
    eq(eng.live.confirmed, 157000); eq(eng.vault.confirmed, 900000)
    eq(eng.live.receive_address(), eng.live.key(0, 16)["address"])
    p1 = eng.plan("live", "vault", 100000, 3)
    eq(p1["recipient"]["address"], eng.vault.key(0, 1)["address"])
    eng.broadcast(eng.sign_live(p1))
    p2 = eng.plan("vault", "live", 300000, 3)
    raises(lambda: eng.sign_live(p2))
    raises(lambda: eng.sign_vault(p2, f, live, "nope nope nope", mat), "Wrong password for the vault")
    s2 = eng.sign_vault(p2, f, live, "vault password 2", mat)
    assert len(s2["hex"]) > 100
    p3 = eng.plan("live", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", 0, 2, send_max=True)
    eq(p3["amount"] + p3["fee"], 157000)
    raises(lambda: eng.plan("live", "vault", 10_000_000, 2), "Not enough")


@test
def replacement_fee_rules():
    def coin(v, confirmed=True):
        return {"txid": os.urandom(32).hex(), "vout": 0, "value": v, "confirmed": confirmed, "pubkey": S.get_public_key(os.urandom(32)), "path": (0, 0)}
    ext = {"script": E.p2wpkh_script(S.get_public_key(os.urandom(32))), "value": 50000, "mine": None}
    ch = E.p2wpkh_script(S.get_public_key(os.urandom(32)))
    ins = [coin(60000)]
    raises(lambda: T.build_replacement(ins, [{**ext, "value": 59000}], 1000, 110, 20, ch), "cancel the payment instead")
    c = T.build_replacement(ins, [{**ext, "value": 59000}], 1000, 110, 20, ch, cancel=True)
    eq(len(c["tx"]["outputs"]), 1); assert c["fee"] >= 1000 + c["vsize"] and c["fee"] >= c["vsize"] * 20
    r = T.build_replacement(ins, [{**ext, "value": 59000}], 1000, 110, 20, ch, [coin(30000)])
    eq(len(r["tx"]["inputs"]), 2); eq(len(r["tx"]["outputs"]), 2); eq(r["tx"]["outputs"][0]["value"], 59000)
    outs = [ext, {"script": ch, "value": 1000, "mine": "same"}]
    keep = T.build_replacement([coin(52000)], outs, 1000, 141, 10, ch)
    eq(keep["fee"], 1410); eq(keep["tx"]["outputs"][1]["value"], 590)
    drop = T.build_replacement([coin(52000)], outs, 1000, 141, 11, ch)
    eq(len(drop["tx"]["outputs"]), 1); eq(drop["fee"], 2000)
    low = T.build_replacement([coin(52000)], outs, 1000, 141, 0.1, ch)
    eq(low["fee"], 1141); eq(ext["value"], 50000)


@test
def engine_speed_up_and_cancel():
    f, mat, live = WALLET["f"], WALLET["mat"], WALLET["live"]
    chain = FakeChain()
    eng = G.Engine(live.net, live.live_seed, live.vault_pub, chain)
    out = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
    out_script = E.address_to_script(out, live.net)[0]
    chain.fund(eng.live.key(0, 0)["address"], 150000)
    chain.fund(eng.live.key(0, 1)["address"], 40000)
    chain.fund(eng.vault.key(0, 0)["address"], 900000)
    eng.sync()

    def send(plan, signed):
        chain.pend(signed, plan)
        eng.sync()
        return signed["txid"]

    def find(i):
        return next((t for t in eng.history if t["txid"] == i), None)
    p = eng.plan("live", out, 50000, 0.1)
    i1 = send(p, eng.sign_live(p))
    eq(find(i1)["kind"], "sent"); eq(eng.replaceable(find(i1)), (True, "live"))
    up = eng.plan_replacement(i1[:10], 5)
    eq(next(o for o in up["tx"]["outputs"] if o["script"] == out_script)["value"], 50000)
    assert all(any(j["txid"] == i["txid"] and j["vout"] == i["vout"] for j in up["tx"]["inputs"]) for i in p["tx"]["inputs"])
    assert up["fee"] >= p["fee"] + up["vsize"] and up["fee"] >= up["vsize"] * 5
    eq(up["amount"], 50000); eq(up["to"], out); eq(up["replaces"], i1)
    s_up = eng.sign_live(up)
    cancel = eng.plan_replacement(i1, 1, cancel=True)
    eq(len(cancel["tx"]["outputs"]), 1); eq(cancel["tx"]["outputs"][0]["script"], eng.live.change_key()["script"])
    eq(cancel["amount"] + cancel["fee"], sum(i["value"] for i in p["tx"]["inputs"]))
    i2 = send(up, s_up)
    assert find(i1) is None, "original replaced"
    p3 = eng.plan("live", out, 60000, 1)
    assert any(i["txid"] == i2 for i in p3["tx"]["inputs"])
    i3 = send(p3, eng.sign_live(p3))
    raises(lambda: eng.plan_replacement(i2, 9), "newer payment")
    assert eng.replaceable(find(i3))[0]
    rid = chain.fund(eng.live.key(0, 2)["address"], 5000, False)
    eng.sync()
    assert "Only the sender" in eng.replaceable(find(rid))[1]
    assert "already confirmed" in eng.replaceable(next(t for t in eng.history if t["confirmed"]))[1]
    raises(lambda: eng.plan_replacement("ab" * 32, 2), "No payment matches")
    pm = eng.plan("vault", "live", 300000, 0.5)
    im = send(pm, eng.sign_vault(pm, f, live, "vault password 2", mat))
    upm = eng.plan_replacement(im, 4)
    eq((upm["from"], upm["to"], upm["amount"]), ("vault", "live", 300000))
    raises(lambda: eng.plan_replacement(im, 4, cancel=True), "Speed it up instead")
    raises(lambda: eng.sign_live(upm), "wrong account")
    eng.sign_vault(upm, f, live, "vault password 2", mat)



@test
def payment_file_vectors():
    cases = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "psbt_vectors.json")))["cases"]
    n = 0
    for c in cases:
        try:
            p = PS.decode_psbt(bytes.fromhex(c["hex"]))
        except ValueError as e:
            assert not c["valid"] or "no inputs" in str(e), c["case"] + ": " + str(e)
            continue
        assert c["valid"], "should be rejected: " + c["case"]
        again = PS.encode_psbt(p)
        eq(len(again), len(c["hex"]) // 2, c["case"])
        eq(PS.decode_psbt(again), p, "nothing lost: " + c["case"])
        n += 1
    eq(n, 12)


def _offline_pair():
    f, mat, live = WALLET["f"], WALLET["mat"], WALLET["live"]
    chain = FakeChain()
    online = G.Engine(live.net, live.live_seed, live.vault_pub, chain)
    chain.fund(online.vault.key(0, 0)["address"], 400000)
    chain.fund(online.vault.key(0, 3)["address"], 90000)
    online.sync()
    offline = G.Engine(live.net, live.live_seed, live.vault_pub, None)
    return f, mat, live, online, offline


@test
def offline_signing_round_trip():
    f, mat, live, online, offline = _offline_pair()
    out = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
    plan = online.plan("vault", out, 420000, 2)
    file = PS.encode_psbt(online.export_psbt(plan))
    p = PS.decode_psbt(file)
    info = offline.inspect_psbt(p)
    eq((info["from"], info["to"], info["amount"], info["fee"], info["signed"]), ("vault", out, 420000, plan["fee"], False))
    raises(lambda: offline.sign_psbt(p, f, live, "vault password 2", W.make_keyfile()[1]), "not the key file")
    signed, txid = offline.sign_psbt(p, f, live, "vault password 2", mat)
    done = online.check_signed_psbt(PS.decode_psbt(PS.encode_psbt(signed)))
    direct = online.sign_vault(plan, f, live, "vault password 2", mat)
    eq(done["hex"], direct["hex"]); eq(txid, direct["txid"]); eq(PS.psbt_txid(p), direct["txid"])
    raises(lambda: online.check_signed_psbt(PS.decode_psbt(file)), "not signed yet")
    forged = PS.decode_psbt(PS.encode_psbt(signed))
    forged["tx"]["outputs"][0]["value"] -= 1000
    raises(lambda: online.check_signed_psbt(forged), "not valid")
    liar = online.export_psbt(plan)
    c = next(i for i, o in enumerate(liar["outputs"]) if o["derivations"])
    o = next(i for i, o in enumerate(liar["outputs"]) if not o["derivations"])
    liar["outputs"][o]["derivations"] = [dict(liar["outputs"][c]["derivations"][0])]
    raises(lambda: offline.inspect_psbt(PS.decode_psbt(PS.encode_psbt(liar))), "does not")
    move = online.plan("vault", "live", 100000, 1)
    eq(offline.inspect_psbt(online.export_psbt(move))["to"], "live")


@test
def quick_refresh_keeps_coins_after_a_gap():
    live = WALLET["live"]
    chain = FakeChain()
    eng = G.Engine(live.net, live.live_seed, live.vault_pub, chain)
    chain.fund(eng.live.key(0, 0)["address"], 5000)
    chain.fund(eng.live.key(0, 12)["address"], 7000)
    eng.sync()
    eq(eng.live.confirmed, 12000)
    chain.fund(eng.live.key(0, 1)["address"], 1000)
    eng.sync(full=False)
    eq(eng.live.confirmed, 13000, "quick refresh")

@test
def notes_and_csv_basics():
    seed = os.urandom(32)
    t = "a1" * 32
    box = NT.seal_notes({t: "rent"}, seed, "w")
    assert "rent" not in json.dumps(box)
    eq(NT.open_notes(box, seed, "w"), {t: "rent"}); eq(NT.open_notes(box, seed, "x"), {}); eq(NT.open_notes(None, seed, "w"), {})
    eq(NT.clean_note("  a\nb\t c "), "a b c"); eq(len(NT.clean_note("x" * 500)), NT.MAX_NOTE)
    eq(NT.btc_text(-50141), "-0.00050141"); eq(NT.btc_text(0), "0.00000000")


@test
def long_history_is_paged():
    live = WALLET["live"]
    chain = FakeChain()
    eng = G.Engine(live.net, live.live_seed, live.vault_pub, chain)
    a = eng.live.key(0, 0)["address"]
    for i in range(60):
        chain.fund(a, 1000 + i)

    def all_txs():
        return [chain.txmap[t] for t in reversed(chain.addrs[a]["txids"])]

    def page(addr, last):
        lst = all_txs()
        i = next(n for n, t in enumerate(lst) if t["txid"] == last)
        return lst[i + 1:i + 26]
    chain.txs = lambda addr: all_txs()[:25] if addr == a else []
    chain.txs_chain = page
    eng.sync()
    eq(len(eng.history), 60)


def cross(d):
    @test
    def opens_wallet_made_by_web_app():
        f = W.parse_wallet_file(open(os.path.join(d, "js-wallet.fidelock")).read())
        live = W.unlock_live(f, "live password 1")
        mat = W.keyfile_material(open(os.path.join(d, "js-keyfile.fidekey"), "rb").read())
        W.unlock_vault(f, live, "vault password 2", mat)
        exp = json.load(open(os.path.join(d, "js-expected.json")))
        eng = G.Engine(live.net, live.live_seed, live.vault_pub, FakeChain())
        eq(eng.live.key(0, 0)["address"], exp["live0"]); eq(eng.live.key(1, 0)["address"], exp["live_change0"])
        eq(eng.vault.key(0, 0)["address"], exp["vault0"])

    @test
    def signs_payment_file_from_web_app():
        f = W.parse_wallet_file(open(os.path.join(d, "js-wallet.fidelock")).read())
        live = W.unlock_live(f, "live password 1")
        mat = W.keyfile_material(open(os.path.join(d, "js-keyfile.fidekey"), "rb").read())
        exp = json.load(open(os.path.join(d, "js-expected.json")))
        raw = open(os.path.join(d, "js-unsigned.psbt"), "rb").read()
        eq(PS.encode_psbt(PS.decode_psbt(raw)), raw, "same bytes from both encoders")
        eng = G.Engine(live.net, live.live_seed, live.vault_pub, None)
        signed, txid = eng.sign_psbt(PS.decode_psbt(raw), f, live, "vault password 2", mat)
        eq(PS.extract_transaction(signed)["hex"], exp["signed_hex"]); eq(txid, exp["txid"])
        open(os.path.join(d, "py-signed.psbt"), "wb").write(PS.encode_psbt(signed))

    @test
    def notes_and_csv_match_web_app():
        f = W.parse_wallet_file(open(os.path.join(d, "js-wallet.fidelock")).read())
        live = W.unlock_live(f, "live password 1")
        n = json.load(open(os.path.join(d, "js-notes.json")))
        eq(NT.open_notes(n["box"], live.live_seed, n["id"]), {"a1" * 32: "from the web app"})
        h = json.load(open(os.path.join(d, "js-history.json")))
        eq(NT.history_csv(h["history"], h["notes"]), open(os.path.join(d, "js-history.csv"), newline="").read(), "same CSV")

    @test
    def writes_wallet_for_web_app():
        text, mat = W.make_keyfile()
        f = W.create_wallet("testnet", "python password", "python vault pw", mat, iterations=100000)
        open(os.path.join(d, "py-wallet.fidelock"), "w").write(W.serialize_wallet_file(f))
        open(os.path.join(d, "py-keyfile.fidekey"), "w").write(text)
        live = W.unlock_live(f, "python password")
        eng = G.Engine(live.net, live.live_seed, live.vault_pub, FakeChain())
        eng.esplora.fund(eng.vault.key(0, 0)["address"], 300000)
        eng.esplora.fund(eng.vault.key(0, 1)["address"], 80000)
        eng.sync()
        plan = eng.plan("vault", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", 330000, 3)
        open(os.path.join(d, "py-unsigned.psbt"), "wb").write(PS.encode_psbt(eng.export_psbt(plan)))
        direct = eng.sign_vault(plan, f, live, "python vault pw", mat)
        json.dump(NT.seal_notes({"b2" * 32: "from the command line"}, live.live_seed, f["id"]), open(os.path.join(d, "py-notes.json"), "w"))
        json.dump({"live0": eng.live.key(0, 0)["address"], "vault0": eng.vault.key(0, 0)["address"], "signed_hex": direct["hex"]},
                  open(os.path.join(d, "py-expected.json"), "w"))


if "--cross" in sys.argv:
    cross(sys.argv[sys.argv.index("--cross") + 1])

print("\n".join(results))
print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)

