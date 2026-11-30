"""The .fidelock wallet file (see docs/FORMAT.md). Same format as the web app."""

import base64
import json
import re
import time

from .crypto import (random_bytes, sha256, hmac_sha256, pbkdf2_sha512, equal,
                     xchacha20poly1305_seal, xchacha20poly1305_open, DecryptError)
from .bip32 import from_seed, derive_path, neuter
from .encoding import get_network

FORMAT = "fidelock-wallet"
VERSION = 1
DEFAULT_ITERATIONS = 600000
MIN_ITERATIONS, MAX_ITERATIONS = 100000, 20000000
MIN_PASSWORD = 10
KEYFILE_HEADER = "FIDELOCK KEYFILE v1"


class WrongSecretError(Exception):
    pass


def b64(b):
    return base64.b64encode(b).decode()


def unb64(s):
    return base64.b64decode(s, validate=True)


def account_path(net):
    return f"m/84'/{net['coin_type']}'/0'"


def _aad(f, section):
    return f"fidelock:{VERSION}:{f['network']}:{f['id']}:{section}".encode()


def _password_key(password, kdf):
    if kdf.get("name") != "pbkdf2-sha512":
        raise ValueError("Unsupported key derivation in wallet file.")
    it = kdf.get("iterations")
    if not isinstance(it, int) or not MIN_ITERATIONS <= it <= MAX_ITERATIONS:
        raise ValueError("Invalid key derivation settings in wallet file.")
    return pbkdf2_sha512(password, unb64(kdf["salt"]), it, 32)


def _seal(key, f, section, obj):
    nonce = random_bytes(24)
    data = xchacha20poly1305_seal(key, nonce, json.dumps(obj, separators=(",", ":")).encode(), _aad(f, section))
    return {"cipher": "xchacha20-poly1305", "nonce": b64(nonce), "data": b64(data)}


def _open(key, f, section, box):
    if box.get("cipher") != "xchacha20-poly1305":
        raise ValueError("Unsupported cipher in wallet file.")
    try:
        pt = xchacha20poly1305_open(key, unb64(box["nonce"]), unb64(box["data"]), _aad(f, section))
    except DecryptError:
        raise WrongSecretError("decrypt")
    return json.loads(pt.decode())


# ---------- key files ----------
def make_keyfile():
    raw = random_bytes(32)
    text = (f"{KEYFILE_HEADER}\n{b64(raw)}\n"
            "This file unlocks the cold vault of a Fidelock wallet. Keep it offline.\n"
            "Losing it means the vault can never be opened. Keep at least two copies.\n")
    return text, keyfile_material(text.encode())


def keyfile_material(data: bytes) -> bytes:
    if len(data) > 1024 * 1024:
        raise ValueError("A key file must be smaller than 1 MiB.")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is not None and text.startswith(KEYFILE_HEADER):
        lines = text.splitlines()
        try:
            raw = unb64(lines[1].strip()) if len(lines) > 1 else b""
        except ValueError:
            raw = b""
        if len(raw) != 32:
            raise ValueError("This Fidelock key file is damaged.")
        return sha256(b"fidelock-keyfile-v1:" + raw)
    if len(data) < 32:
        raise ValueError("This file is too small to be a key file. Use a Fidelock key file or an SSH private key.")
    return sha256(b"fidelock-keyfile-v1:" + data)


_PUBLIC_KEY_PATTERNS = [
    re.compile(r"^(ssh-(rsa|dss|ed25519|ed448)|ecdsa-sha2-[a-z0-9-]+|sk-(ssh|ecdsa)-\S+) AAAA", re.M),
    re.compile(r"-----BEGIN (SSH2 |RSA |EC )?PUBLIC KEY-----"),
    re.compile(r"-----BEGIN CERTIFICATE-----"),
    re.compile(r"-----BEGIN PGP PUBLIC KEY BLOCK-----"),
]


def new_keyfile_material(data: bytes, name: str = "") -> bytes:
    """Like keyfile_material, but refuses public keys (used when creating a wallet)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if re.search(r"\.(pub|crt|cer|asc)$", name, re.I) or (text is not None and any(p.search(text) for p in _PUBLIC_KEY_PATTERNS)):
        raise ValueError("This is a public key. Public keys are meant to be shared, so they cannot protect your vault. "
                         "Create a Fidelock key file, or use a private key file instead.")
    return keyfile_material(data)


def keyfile_id(material):
    return sha256(b"fidelock-keyfile-id:" + material).hex()[:8]


def _vault_key(pass_key, material):
    return hmac_sha256(pass_key, b"fidelock-vault-v1:" + material)


# ---------- create / open ----------
def create_wallet(network, password, vault_password, keyfile, iterations=DEFAULT_ITERATIONS, label=""):
    net = get_network(network)
    if len(password) < MIN_PASSWORD or len(vault_password) < MIN_PASSWORD:
        raise ValueError(f"Passwords must be at least {MIN_PASSWORD} characters.")
    live_seed, vault_seed = random_bytes(32), random_bytes(32)
    vacct = neuter(derive_path(from_seed(vault_seed), account_path(net)))
    f = {"format": FORMAT, "version": VERSION, "network": net["name"], "id": random_bytes(8).hex(),
         "created": int(time.time()), "label": str(label)[:64]}
    live_kdf = {"name": "pbkdf2-sha512", "iterations": iterations, "salt": b64(random_bytes(16))}
    vault_kdf = {"name": "pbkdf2-sha512", "iterations": iterations, "salt": b64(random_bytes(16))}
    live_key = _password_key(password, live_kdf)
    vk = _vault_key(_password_key(vault_password, vault_kdf), keyfile)
    f["live"] = {"kdf": live_kdf, **_seal(live_key, f, "live", {
        "seed": live_seed.hex(),
        "vault": {"publicKey": vacct.public_key.hex(), "chainCode": vacct.chain_code.hex()}})}
    f["vault"] = {"kdf": vault_kdf, "keyfile": keyfile_id(keyfile), **_seal(vk, f, "vault", {"seed": vault_seed.hex()})}
    live = unlock_live(f, password)
    unlock_vault(f, live, vault_password, keyfile)
    return f


def parse_wallet_file(text):
    try:
        f = json.loads(text) if isinstance(text, (str, bytes)) else text
    except ValueError:
        raise ValueError("This is not a Fidelock wallet file.")
    if not isinstance(f, dict) or f.get("format") != FORMAT:
        raise ValueError("This is not a Fidelock wallet file.")
    if f.get("version") != VERSION:
        raise ValueError("This wallet file needs a newer version of Fidelock.")
    get_network(f.get("network"))
    fid = f.get("id")
    if not (isinstance(fid, str) and len(fid) == 16 and all(c in "0123456789abcdef" for c in fid)) \
            or not isinstance(f.get("live"), dict) or not isinstance(f.get("vault"), dict):
        raise ValueError("This wallet file is damaged.")
    return f


def serialize_wallet_file(f):
    return json.dumps(f, indent=2) + "\n"


class Live:
    def __init__(self, net, live_seed, vault_pub, live_key):
        self.net, self.live_seed, self.vault_pub, self.live_key = net, live_seed, vault_pub, live_key


def unlock_live(f, password) -> Live:
    key = _password_key(password, f["live"]["kdf"])
    try:
        payload = _open(key, f, "live", f["live"])
    except WrongSecretError:
        raise WrongSecretError("Wrong password.")
    vault_pub = {"public_key": bytes.fromhex(payload["vault"]["publicKey"]), "chain_code": bytes.fromhex(payload["vault"]["chainCode"])}
    return Live(get_network(f["network"]), bytes.fromhex(payload["seed"]), vault_pub, key)


def unlock_vault(f, live: Live, vault_password, keyfile) -> bytes:
    if keyfile_id(keyfile) != f["vault"].get("keyfile"):
        raise WrongSecretError("This is not the key file for this wallet.")
    vk = _vault_key(_password_key(vault_password, f["vault"]["kdf"]), keyfile)
    try:
        payload = _open(vk, f, "vault", f["vault"])
    except WrongSecretError:
        raise WrongSecretError("Wrong vault password.")
    seed = bytes.fromhex(payload["seed"])
    acct = derive_path(from_seed(seed), account_path(live.net))
    if not (equal(acct.public_key, live.vault_pub["public_key"]) and equal(acct.chain_code, live.vault_pub["chain_code"])):
        raise ValueError("The vault does not match this wallet. The file may be damaged.")
    return seed


def prefs_key(live_key):
    return hmac_sha256(live_key, b"fidelock-prefs-v1")


def seal_prefs(live_key, f, obj):
    return _seal(prefs_key(live_key), f, "prefs", obj)


def open_prefs(live_key, f, box):
    return _open(prefs_key(live_key), f, "prefs", box)
