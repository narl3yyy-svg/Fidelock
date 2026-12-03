"""secp256k1: public keys and ECDSA signatures (RFC 6979, low-S)."""

from functools import lru_cache

from .crypto import hmac_sha256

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


def _add_affine(p1, x2, y2):
    """Adds a point with Z = 1 to a Jacobian point (fewer multiplications than _add)."""
    X1, Y1, Z1 = p1
    if Z1 == 0:
        return x2, y2, 1
    Z1Z1 = Z1 * Z1 % P
    U2, S2 = x2 * Z1Z1 % P, y2 * Z1 * Z1Z1 % P
    if X1 == U2:
        return _dbl(p1) if Y1 == S2 else INF
    H, R = (U2 - X1) % P, (S2 - Y1) % P
    HH = H * H % P
    HHH = H * HH % P
    V = X1 * HH % P
    X3 = (R * R - HHH - 2 * V) % P
    return X3, (R * (V - X3) - Y1 * HHH) % P, Z1 * H % P


_G_TABLE = None


def _g_table():
    """j * 16^i * G for i < 64 and 1 <= j < 16, in affine form, built once on first use."""
    global _G_TABLE
    if _G_TABLE is None:
        pts, base = [], G
        for _ in range(64):
            acc = base
            for _ in range(15):
                pts.append(acc)
                acc = _add(acc, base)
            base = acc
        # one inversion for all points (Montgomery's trick)
        prefix, run = [], 1
        for p in pts:
            prefix.append(run)
            run = run * p[2] % P
        inv_run = pow(run, -1, P)
        table = [None] * len(pts)
        for i in range(len(pts) - 1, -1, -1):
            zi = inv_run * prefix[i] % P
            inv_run = inv_run * pts[i][2] % P
            zi2 = zi * zi % P
            table[i] = (pts[i][0] * zi2 % P, pts[i][1] * zi2 * zi % P)
        _G_TABLE = table
    return _G_TABLE


def _mul_g(k):
    """k * G with the fixed-base table: at most 64 mixed additions, no doublings."""
    k %= N
    t, r, i = _g_table(), INF, 0
    while k:
        nib = k & 15
        if nib:
            r = _add_affine(r, *t[i * 15 + nib - 1])
        k >>= 4
        i += 1
    return r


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


@lru_cache(maxsize=32)
def _decode_cached(b: bytes):
    """Every address of an account comes from the same chain key: decode it once."""
    return decode_point(b)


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
    return encode_point(_affine(_mul_g(_priv_int(priv))))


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
    x, y = _decode_cached(bytes(pub))
    r = _affine(_add_affine(_mul_g(t), x, y))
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
        r = _affine(_mul_g(k))[0] % N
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
        Q = _decode_cached(bytes(pub))
    except ValueError:
        return False
    w = pow(s, -1, N)
    R = _affine(_add(_mul_g(int.from_bytes(h, "big") * w % N), _mul((Q[0], Q[1], 1), r * w % N)))
    return R is not None and R[0] % N == r


def _der_int(n):
    b = n.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def signature_to_der(sig) -> bytes:
    body = _der_int(sig[0]) + _der_int(sig[1])
    return b"\x30" + bytes([len(body)]) + body
