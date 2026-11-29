"""secp256k1: public keys, ECDSA (RFC 6979, low-S), BIP340 Schnorr, ECDH."""

from .crypto import hmac_sha256, tagged_hash

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8, 1)
INF = (0, 1, 0)


def _dbl(p):
    X, Y, Z = p
    if Z == 0 or Y == 0:
        return INF
    YY = Y * Y % P
    S = 4 * X * YY % P
    M = 3 * X * X % P
    X3 = (M * M - 2 * S) % P
    return X3, (M * (S - X3) - 8 * YY * YY) % P, 2 * Y * Z % P


def _add(p1, p2):
    X1, Y1, Z1 = p1
    X2, Y2, Z2 = p2
    if Z1 == 0:
        return p2
    if Z2 == 0:
        return p1
    Z1Z1, Z2Z2 = Z1 * Z1 % P, Z2 * Z2 % P
    U1, U2 = X1 * Z2Z2 % P, X2 * Z1Z1 % P
    S1, S2 = Y1 * Z2 * Z2Z2 % P, Y2 * Z1 * Z1Z1 % P
    if U1 == U2:
        return _dbl(p1) if S1 == S2 else INF
    H, R = (U2 - U1) % P, (S2 - S1) % P
    HH = H * H % P
    HHH = H * HH % P
    V = U1 * HH % P
    X3 = (R * R - HHH - 2 * V) % P
    return X3, (R * (V - X3) - S1 * HHH) % P, Z1 * Z2 * H % P


def _mul(pt, k):
    k %= N
    r, q = INF, pt
    while k:
        if k & 1:
            r = _add(r, q)
        q = _dbl(q)
        k >>= 1
    return r


def _affine(p):
    X, Y, Z = p
    if Z == 0:
        return None
    zi = pow(Z, -1, P)
    zi2 = zi * zi % P
    return X * zi2 % P, Y * zi2 * zi % P


def _lift_x(x):
    if not 0 < x < P:
        raise ValueError("invalid x coordinate")
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        raise ValueError("x is not on the curve")
    return x, (y if y % 2 == 0 else P - y)


def decode_point(b: bytes):
    if len(b) == 33 and b[0] in (2, 3):
        x, y = _lift_x(int.from_bytes(b[1:], "big"))
        if (y & 1) != (b[0] == 3):
            y = P - y
        return x, y
    if len(b) == 65 and b[0] == 4:
        x, y = int.from_bytes(b[1:33], "big"), int.from_bytes(b[33:], "big")
        if x >= P or y >= P or (y * y - x * x * x - 7) % P:
            raise ValueError("point is not on the curve")
        return x, y
    raise ValueError("invalid public key encoding")


def encode_point(pt) -> bytes:
    x, y = pt
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


def is_valid_private_key(priv: bytes) -> bool:
    return len(priv) == 32 and 0 < int.from_bytes(priv, "big") < N


def _priv_int(priv):
    if not is_valid_private_key(priv):
        raise ValueError("invalid private key")
    return int.from_bytes(priv, "big")


def get_public_key(priv: bytes) -> bytes:
    return encode_point(_affine(_mul(G, _priv_int(priv))))


def private_add(priv: bytes, tweak: bytes) -> bytes:
    t = int.from_bytes(tweak, "big")
    if t >= N:
        raise ValueError("tweak out of range")
    r = (_priv_int(priv) + t) % N
    if r == 0:
        raise ValueError("derived key is zero")
    return r.to_bytes(32, "big")


def public_add_tweak(pub: bytes, tweak: bytes) -> bytes:
    t = int.from_bytes(tweak, "big")
    if t >= N:
        raise ValueError("tweak out of range")
    x, y = decode_point(pub)
    r = _affine(_add((x, y, 1), _mul(G, t)))
    if r is None:
        raise ValueError("derived key is infinity")
    return encode_point(r)


def _rfc6979(priv: bytes, h: bytes):
    x = _priv_int(priv).to_bytes(32, "big")
    h1 = (int.from_bytes(h, "big") % N).to_bytes(32, "big")
    V, K = b"\x01" * 32, b"\x00" * 32
    K = hmac_sha256(K, V + b"\x00" + x + h1)
    V = hmac_sha256(K, V)
    K = hmac_sha256(K, V + b"\x01" + x + h1)
    V = hmac_sha256(K, V)
    while True:
        V = hmac_sha256(K, V)
        k = int.from_bytes(V, "big")
        if 0 < k < N:
            yield k
        K = hmac_sha256(K, V + b"\x00")
        V = hmac_sha256(K, V)


def ecdsa_sign(h: bytes, priv: bytes):
    if len(h) != 32:
        raise ValueError("hash must be 32 bytes")
    d = _priv_int(priv)
    z = int.from_bytes(h, "big")
    for k in _rfc6979(priv, h):
        r = _affine(_mul(G, k))[0] % N
        if r == 0:
            continue
        s = pow(k, -1, N) * (z + r * d) % N
        if s == 0:
            continue
        if s > N // 2:
            s = N - s
        return r, s


def ecdsa_verify(sig, h: bytes, pub: bytes) -> bool:
    r, s = sig
    if not (0 < r < N and 0 < s < N):
        return False
    try:
        Q = decode_point(pub)
    except ValueError:
        return False
    w = pow(s, -1, N)
    R = _affine(_add(_mul(G, int.from_bytes(h, "big") * w % N), _mul((Q[0], Q[1], 1), r * w % N)))
    return R is not None and R[0] % N == r


def _der_int(n):
    b = n.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def signature_to_der(sig) -> bytes:
    body = _der_int(sig[0]) + _der_int(sig[1])
    return b"\x30" + bytes([len(body)]) + body


def schnorr_public_key(priv: bytes) -> bytes:
    return _affine(_mul(G, _priv_int(priv)))[0].to_bytes(32, "big")


def schnorr_sign(msg: bytes, priv: bytes, aux: bytes) -> bytes:
    d0 = _priv_int(priv)
    Pt = _affine(_mul(G, d0))
    d = d0 if Pt[1] % 2 == 0 else N - d0
    px = Pt[0].to_bytes(32, "big")
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), tagged_hash("BIP0340/aux", aux)))
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t, px, msg), "big") % N
    if k0 == 0:
        raise ValueError("nonce is zero")
    R = _affine(_mul(G, k0))
    k = k0 if R[1] % 2 == 0 else N - k0
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx, px, msg), "big") % N
    sig = rx + ((k + e * d) % N).to_bytes(32, "big")
    if not schnorr_verify(sig, msg, px):
        raise ValueError("signature self-check failed")
    return sig


def schnorr_verify(sig: bytes, msg: bytes, pubx: bytes) -> bool:
    if len(sig) != 64 or len(pubx) != 32:
        return False
    try:
        Pt = _lift_x(int.from_bytes(pubx, "big"))
    except ValueError:
        return False
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if r >= P or s >= N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig[:32], pubx, msg), "big") % N
    R = _affine(_add(_mul(G, s), _mul((Pt[0], Pt[1], 1), N - e)))
    return R is not None and R[1] % 2 == 0 and R[0] == r


def ecdh_x(priv: bytes, pub: bytes) -> bytes:
    pt = _lift_x(int.from_bytes(pub, "big")) if len(pub) == 32 else decode_point(pub)
    r = _affine(_mul((pt[0], pt[1], 1), _priv_int(priv)))
    if r is None:
        raise ValueError("invalid shared point")
    return r[0].to_bytes(32, "big")
