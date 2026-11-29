"""Hashes, key derivation and authenticated encryption. Python standard library only.

ChaCha20, Poly1305 and XChaCha20-Poly1305 are implemented here because the
standard library has no authenticated cipher. RIPEMD-160 falls back to a pure
implementation when OpenSSL does not provide it.
"""

import hashlib
import hmac as _hmac
import os
import struct
import unicodedata


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha512(b: bytes) -> bytes:
    return hashlib.sha512(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return _hmac.new(key, msg, hashlib.sha256).digest()


def hmac_sha512(key: bytes, msg: bytes) -> bytes:
    return _hmac.new(key, msg, hashlib.sha512).digest()


def equal(a: bytes, b: bytes) -> bool:
    return _hmac.compare_digest(a, b)


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac_sha256(prk, t + info + bytes([i]))
        out += t
        i += 1
    return out[:length]


_TAGS = {}


def tagged_hash(tag: str, *msgs: bytes) -> bytes:
    th = _TAGS.get(tag)
    if th is None:
        th = _TAGS[tag] = sha256(tag.encode())
    return sha256(th + th + b"".join(msgs))


def pbkdf2_sha512(password: str, salt: bytes, iterations: int, length: int) -> bytes:
    pw = unicodedata.normalize("NFC", password).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", pw, salt, iterations, length)


# ---------- RIPEMD-160 ----------
_RL = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
       3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
       4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
_RR = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
       15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
       12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
_SL = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
       11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
       9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
_SR = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
       9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
       8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
_KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
_M32 = 0xFFFFFFFF


def _rf(j, x, y, z):
    if j == 0:
        return x ^ y ^ z
    if j == 1:
        return (x & y) | (~x & z)
    if j == 2:
        return (x | (~y & _M32)) ^ z
    if j == 3:
        return (x & z) | (y & ~z)
    return x ^ (y | (~z & _M32))


def _rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & _M32


def ripemd160_pure(msg: bytes) -> bytes:
    ml = len(msg) * 8
    msg = msg + b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + struct.pack("<Q", ml)
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    for off in range(0, len(msg), 64):
        X = struct.unpack("<16I", msg[off:off + 64])
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            rnd = j >> 4
            t = (_rotl((al + (_rf(rnd, bl, cl, dl) & _M32) + X[_RL[j]] + _KL[rnd]) & _M32, _SL[j]) + el) & _M32
            al, el, dl, cl, bl = el, dl, _rotl(cl, 10), bl, t
            t = (_rotl((ar + (_rf(4 - rnd, br, cr, dr) & _M32) + X[_RR[j]] + _KR[rnd]) & _M32, _SR[j]) + er) & _M32
            ar, er, dr, cr, br = er, dr, _rotl(cr, 10), br, t
        t = (h[1] + cl + dr) & _M32
        h[1] = (h[2] + dl + er) & _M32
        h[2] = (h[3] + el + ar) & _M32
        h[3] = (h[4] + al + br) & _M32
        h[4] = (h[0] + bl + cr) & _M32
        h[0] = t
    return struct.pack("<5I", *h)


def ripemd160(b: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", b).digest()
    except (ValueError, TypeError):
        return ripemd160_pure(b)


def hash160(b: bytes) -> bytes:
    return ripemd160(sha256(b))


# ---------- ChaCha20 / Poly1305 ----------
_SIGMA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def _rounds(x):
    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & _M32; x[d] ^= x[a]; x[d] = ((x[d] << 16) | (x[d] >> 16)) & _M32
        x[c] = (x[c] + x[d]) & _M32; x[b] ^= x[c]; x[b] = ((x[b] << 12) | (x[b] >> 20)) & _M32
        x[a] = (x[a] + x[b]) & _M32; x[d] ^= x[a]; x[d] = ((x[d] << 8) | (x[d] >> 24)) & _M32
        x[c] = (x[c] + x[d]) & _M32; x[b] ^= x[c]; x[b] = ((x[b] << 7) | (x[b] >> 25)) & _M32
    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)


def chacha20_block(key: bytes, counter: int, nonce12: bytes) -> bytes:
    s = list(_SIGMA) + list(struct.unpack("<8I", key)) + [counter & _M32] + list(struct.unpack("<3I", nonce12))
    x = s[:]
    _rounds(x)
    return struct.pack("<16I", *[(x[i] + s[i]) & _M32 for i in range(16)])


def chacha20(key: bytes, nonce12: bytes, counter: int, data: bytes) -> bytes:
    if len(key) != 32 or len(nonce12) != 12:
        raise ValueError("bad chacha20 key or nonce")
    out = bytearray(len(data))
    for i, off in enumerate(range(0, len(data), 64)):
        ks = chacha20_block(key, counter + i, nonce12)
        chunk = data[off:off + 64]
        out[off:off + len(chunk)] = bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    x = list(_SIGMA) + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    _rounds(x)
    return struct.pack("<8I", *(x[0:4] + x[12:16]))


def poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        block = msg[off:off + 16]
        acc = ((acc + int.from_bytes(block, "little") + (1 << (8 * len(block)))) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(n):
    return b"\x00" * ((16 - n % 16) % 16)


def _mac_data(aad, ct):
    return aad + _pad16(len(aad)) + ct + _pad16(len(ct)) + struct.pack("<QQ", len(aad), len(ct))


class DecryptError(Exception):
    pass


def chacha20poly1305_seal(key, nonce12, plaintext, aad=b""):
    otk = chacha20_block(key, 0, nonce12)[:32]
    ct = chacha20(key, nonce12, 1, plaintext)
    return ct + poly1305(otk, _mac_data(aad, ct))


def chacha20poly1305_open(key, nonce12, sealed, aad=b""):
    if len(sealed) < 16:
        raise DecryptError("ciphertext too short")
    ct, tag = sealed[:-16], sealed[-16:]
    otk = chacha20_block(key, 0, nonce12)[:32]
    if not equal(poly1305(otk, _mac_data(aad, ct)), tag):
        raise DecryptError("decryption failed")
    return chacha20(key, nonce12, 1, ct)


def _xparams(key, nonce24):
    if len(nonce24) != 24:
        raise ValueError("xchacha nonce must be 24 bytes")
    return hchacha20(key, nonce24[:16]), b"\x00" * 4 + nonce24[16:]


def xchacha20poly1305_seal(key, nonce24, plaintext, aad=b""):
    sub, n12 = _xparams(key, nonce24)
    return chacha20poly1305_seal(sub, n12, plaintext, aad)


def xchacha20poly1305_open(key, nonce24, sealed, aad=b""):
    sub, n12 = _xparams(key, nonce24)
    return chacha20poly1305_open(sub, n12, sealed, aad)


# ---------- AES (for NIP-04 only; older Lightning wallets) ----------
def _aes_tables():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    return sbox, inv


_SBOX, _INV_SBOX = _aes_tables()


def _xt(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xt(a)
        b >>= 1
    return r


def _key_expand(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1][:]
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _xt(rcon)
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)], nr


def _aes_encrypt_block(rk, nr, block):
    s = [b ^ k for b, k in zip(block, rk[0])]
    for rnd in range(1, nr + 1):
        s = [_SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if rnd != nr:
            n = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                n += [_gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3], a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3],
                      a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3), _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)]
            s = n
        s = [b ^ k for b, k in zip(s, rk[rnd])]
    return bytes(s)


def _aes_decrypt_block(rk, nr, block):
    s = [b ^ k for b, k in zip(block, rk[nr])]
    for rnd in range(nr - 1, -1, -1):
        s = [s[(i - 4 * (i % 4)) % 16] for i in range(16)]
        s = [_INV_SBOX[b] for b in s]
        s = [b ^ k for b, k in zip(s, rk[rnd])]
        if rnd != 0:
            n = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                n += [_gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9),
                      _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13),
                      _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11),
                      _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)]
            s = n
    return bytes(s)


def aes_cbc_encrypt(key, iv, data):
    rk, nr = _key_expand(key)
    pad = 16 - len(data) % 16
    data = data + bytes([pad]) * pad
    out, prev = b"", iv
    for off in range(0, len(data), 16):
        prev = _aes_encrypt_block(rk, nr, bytes(a ^ b for a, b in zip(data[off:off + 16], prev)))
        out += prev
    return out


def aes_cbc_decrypt(key, iv, data):
    if len(data) == 0 or len(data) % 16:
        raise DecryptError("invalid ciphertext length")
    rk, nr = _key_expand(key)
    out, prev = b"", iv
    for off in range(0, len(data), 16):
        block = data[off:off + 16]
        out += bytes(a ^ b for a, b in zip(_aes_decrypt_block(rk, nr, block), prev))
        prev = block
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        raise DecryptError("invalid padding")
    return out[:-pad]
