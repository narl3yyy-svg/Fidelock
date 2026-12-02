"""Bech32/Bech32m, Base58Check, networks and addresses."""

from .crypto import sha256d, hash160, equal

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
BECH32, BECH32M = 1, 0x2BC830A3


def _polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GEN[i]
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def bech32_encode(hrp, words, spec):
    mod = _polymod(_hrp_expand(hrp) + list(words) + [0] * 6) ^ spec
    return hrp + "1" + "".join(CHARSET[w] for w in words) + "".join(CHARSET[(mod >> 5 * (5 - i)) & 31] for i in range(6))


def bech32_decode(s, limit=90):
    if len(s) > limit:
        raise ValueError("bech32 string too long")
    if s != s.lower() and s != s.upper():
        raise ValueError("mixed case")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s):
        raise ValueError("invalid bech32 separator")
    hrp = s[:pos]
    if any(ord(c) < 33 or ord(c) > 126 for c in hrp):
        raise ValueError("invalid bech32 prefix")
    words = []
    for c in s[pos + 1:]:
        v = CHARSET.find(c)
        if v < 0:
            raise ValueError("invalid bech32 character")
        words.append(v)
    chk = _polymod(_hrp_expand(hrp) + words)
    if chk not in (BECH32, BECH32M):
        raise ValueError("invalid bech32 checksum")
    return hrp, words[:-6], chk


def convert_bits(data, frm, to, pad):
    acc = bits = 0
    out = []
    maxv = (1 << to) - 1
    for v in data:
        if v < 0 or v >> frm:
            raise ValueError("invalid value")
        acc = (acc << frm) | v
        bits += frm
        while bits >= to:
            bits -= to
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (to - bits)) & maxv)
    elif bits >= frm or ((acc << (to - bits)) & maxv):
        raise ValueError("invalid padding")
    return out


def encode_segwit(hrp, version, program):
    return bech32_encode(hrp, [version] + convert_bits(program, 8, 5, True), BECH32 if version == 0 else BECH32M)


def decode_segwit(hrp, addr):
    h, words, spec = bech32_decode(addr)
    if h != hrp:
        raise ValueError("address is for a different network")
    if not words:
        raise ValueError("empty segwit data")
    version = words[0]
    if version > 16:
        raise ValueError("invalid witness version")
    program = bytes(convert_bits(words[1:], 5, 8, False))
    if not 2 <= len(program) <= 40:
        raise ValueError("invalid witness program length")
    if version == 0 and len(program) not in (20, 32):
        raise ValueError("invalid v0 program length")
    if (version == 0) != (spec == BECH32):
        raise ValueError("wrong checksum type for witness version")
    return version, program


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58_encode(b):
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = _B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\x00"))) + s


def base58_decode(s):
    n = 0
    for c in s:
        v = _B58.find(c)
        if v < 0:
            raise ValueError("invalid base58 character")
        n = n * 58 + v
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + body


def base58check_encode(payload):
    return base58_encode(payload + sha256d(payload)[:4])


def base58check_decode(s):
    b = base58_decode(s)
    if len(b) < 5 or not equal(sha256d(b[:-4])[:4], b[-4:]):
        raise ValueError("invalid base58 checksum")
    return b[:-4]


NETWORKS = {
    "mainnet": dict(name="mainnet", label="Bitcoin", hrp="bc", coin_type=0, p2pkh=0x00, p2sh=0x05,
                    servers=["https://mempool.space/api", "https://blockstream.info/api"], explorer="https://mempool.space"),
    "testnet": dict(name="testnet", label="Testnet4", hrp="tb", coin_type=1, p2pkh=0x6F, p2sh=0xC4,
                    servers=["https://mempool.space/testnet4/api"], explorer="https://mempool.space/testnet4"),
    "signet": dict(name="signet", label="Signet", hrp="tb", coin_type=1, p2pkh=0x6F, p2sh=0xC4,
                   servers=["https://mempool.space/signet/api", "https://blockstream.info/signet/api"], explorer="https://mempool.space/signet"),
}


def get_network(name):
    if name not in NETWORKS:
        raise ValueError("unknown network " + str(name))
    return NETWORKS[name]


def p2wpkh_script(pubkey):
    return b"\x00\x14" + hash160(pubkey)


def p2wpkh_address(pubkey, net):
    return encode_segwit(net["hrp"], 0, hash160(pubkey))


def address_to_script(address, net):
    """Returns (script, type) for any standard address, or raises ValueError."""
    a = address.strip()
    low = a.lower()
    if low.startswith(("bc1", "tb1", "bcrt1")):
        version, program = decode_segwit(net["hrp"], a)
        op = 0 if version == 0 else 0x50 + version
        if version == 0:
            kind = "p2wpkh" if len(program) == 20 else "p2wsh"
        else:
            kind = "p2tr" if version == 1 and len(program) == 32 else "witness"
        return bytes([op, len(program)]) + program, kind
    try:
        payload = base58check_decode(a)
    except ValueError:
        raise ValueError("This is not a valid Bitcoin address.")
    if len(payload) != 21:
        raise ValueError("This is not a valid Bitcoin address.")
    ver, h = payload[0], payload[1:]
    if ver == net["p2pkh"]:
        return b"\x76\xa9\x14" + h + b"\x88\xac", "p2pkh"
    if ver == net["p2sh"]:
        return b"\xa9\x14" + h + b"\x87", "p2sh"
    raise ValueError("This address is for a different Bitcoin network.")


def is_valid_address(address, net):
    try:
        address_to_script(address, net)
        return True
    except ValueError:
        return False


def script_to_address(script, net):
    """The address for a standard output script, or None for any other script."""
    s = bytes(script)
    if 4 <= len(s) <= 42 and (s[0] == 0 or 0x51 <= s[0] <= 0x60) and s[1] == len(s) - 2 and 2 <= s[1] <= 40:
        version = 0 if s[0] == 0 else s[0] - 0x50
        if version == 0 and s[1] not in (20, 32):
            return None
        return encode_segwit(net["hrp"], version, s[2:])
    if len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac":
        return base58check_encode(bytes([net["p2pkh"]]) + s[3:23])
    if len(s) == 23 and s[:2] == b"\xa9\x14" and s[22] == 0x87:
        return base58check_encode(bytes([net["p2sh"]]) + s[2:22])
    return None
