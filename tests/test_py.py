"""Fidelock Python core tests. Run: python3 tests/test_py.py [--cross DIR]

Checks every primitive against official test vectors and OpenSSL (through the
`openssl` command when present), runs the wallet against a simulated chain, and with
--cross DIR opens a wallet written by the JavaScript app (see tests/run_all.sh).
"""

import base64
import json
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
from fidelock import lightning as L  # noqa: E402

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
def bip340_vectors():
    for sk, pk, aux, msg, sig in V["bip340"]:
        eq(S.schnorr_public_key(bx(sk)).hex().upper(), pk)
        eq(S.schnorr_sign(bx(msg), bx(sk), bx(aux)).hex().upper(), sig)
        assert S.schnorr_verify(bx(sig), bx(msg), bx(pk))
        t = bytearray(bx(sig)); t[3] ^= 1
        assert not S.schnorr_verify(bytes(t), bx(msg), bx(pk))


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
def aes_fips197_and_openssl():
    rk, nr = C._key_expand(bx("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
    eq(C._aes_encrypt_block(rk, nr, bx("00112233445566778899aabbccddeeff")).hex(), "8ea2b7ca516745bfeafc49904b496089")
    eq(C._aes_decrypt_block(rk, nr, bx("8ea2b7ca516745bfeafc49904b496089")).hex(), "00112233445566778899aabbccddeeff")
    for n in (0, 1, 15, 16, 17, 100):
        k, iv, m = os.urandom(32), os.urandom(16), os.urandom(n)
        ct = C.aes_cbc_encrypt(k, iv, m)
        eq(C.aes_cbc_decrypt(k, iv, ct), m)
        if have_openssl():
            r = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-K", k.hex(), "-iv", iv.hex()], input=m, capture_output=True)
            eq(r.stdout, ct, "openssl aes")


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
        keys = [os.urandom(32) for _ in range(1 + trial % 4)]
        utxos = [{"txid": os.urandom(32).hex(), "vout": i, "value": random.randint(1000, 400000), "confirmed": True,
                  "pubkey": S.get_public_key(k), "path": (0, i)} for i, k in enumerate(keys)]
        total = sum(u["value"] for u in utxos)
        rec = {"script": E.p2wpkh_script(S.get_public_key(os.urandom(32))), "type": "p2wpkh", "value": max(294, int(total * random.random() * 0.9))}
        try:
            b = T.build_transaction(utxos, rec, 1 + trial, E.p2wpkh_script(S.get_public_key(os.urandom(32))), trial % 5 == 0)
        except ValueError:
            continue
        signed = T.sign_transaction(b["tx"], lambda i: keys[i["path"][1]])
        assert signed["vsize"] <= b["vsize"]
        eq(sum(i["value"] for i in b["tx"]["inputs"]) - sum(o["value"] for o in b["tx"]["outputs"]), b["fee"])
        assert b["fee"] >= signed["vsize"] * (1 + trial)


@test
def nip44_vectors():
    for a, b, ck in V["nip44"]["conversation_keys"]:
        eq(L.nip44_conversation_key(bx(a), bx(b)).hex(), ck)
    for s1, s2, ck, nonce, pt, payload in V["nip44"]["encrypt"]:
        eq(L.nip44_conversation_key(bx(s1), S.schnorr_public_key(bx(s2))).hex(), ck)
        eq(L.nip44_encrypt(pt, bx(ck), bx(nonce)), payload)
        eq(L.nip44_decrypt(payload, bx(ck)), pt)
    for a, b in V["nip44"]["padded_len"]:
        eq(L.calc_padded_len(a), b)


@test
def nip04_and_events():
    a, b = os.urandom(32), os.urandom(32)
    eq(L.nip04_decrypt(L.nip04_encrypt("héllo", a, S.schnorr_public_key(b)), b, S.schnorr_public_key(a)), "héllo")
    ev = L.sign_event({"kind": 23194, "created_at": 1700000000, "tags": [["p", "ab" * 32]], "content": "x"}, a)
    assert L.verify_event(ev)
    ev["content"] = "y"
    assert not L.verify_event(ev)


@test
def bolt11_vector():
    inv = L.decode_invoice(V["bolt11"]["invoice"])
    eq(inv["amount_sats"], V["bolt11"]["amount_sats"]); eq(inv["description"], V["bolt11"]["description"])
    eq(inv["expiry"], V["bolt11"]["expiry"]); eq(inv["payment_hash"], V["bolt11"]["payment_hash"])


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
    raises(lambda: W.unlock_vault(f, live, "nope nope nope", mat), "Wrong vault password")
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
    raises(lambda: eng.sign_vault(p2, f, live, "nope nope nope", mat), "Wrong vault password")
    s2 = eng.sign_vault(p2, f, live, "vault password 2", mat)
    assert len(s2["hex"]) > 100
    p3 = eng.plan("live", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", 0, 2, send_max=True)
    eq(p3["amount"] + p3["fee"], 157000)
    raises(lambda: eng.plan("live", "vault", 10_000_000, 2), "Not enough")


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
        eq(W.open_prefs(live.live_key, f, exp["prefs"])["nwc"], "nostr+walletconnect://test")

    @test
    def writes_wallet_for_web_app():
        text, mat = W.make_keyfile()
        f = W.create_wallet("testnet", "python password", "python vault pw", mat, iterations=100000)
        open(os.path.join(d, "py-wallet.fidelock"), "w").write(W.serialize_wallet_file(f))
        open(os.path.join(d, "py-keyfile.fidekey"), "w").write(text)
        live = W.unlock_live(f, "python password")
        eng = G.Engine(live.net, live.live_seed, live.vault_pub, FakeChain())
        a, b = os.urandom(32), os.urandom(32)
        ck = L.nip44_conversation_key(a, S.schnorr_public_key(b))
        json.dump({"live0": eng.live.key(0, 0)["address"], "vault0": eng.vault.key(0, 0)["address"],
                   "nip_priv_b": b.hex(), "nip_pub_a": S.schnorr_public_key(a).hex(),
                   "nip04": L.nip04_encrypt("from python ✓", a, S.schnorr_public_key(b)),
                   "nip44": L.nip44_encrypt("from python ✓", ck),
                   "prefs": W.seal_prefs(live.live_key, f, {"nwc": "py"})}, open(os.path.join(d, "py-expected.json"), "w"))


if "--cross" in sys.argv:
    cross(sys.argv[sys.argv.index("--cross") + 1])

print("\n".join(results))
print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
