"""BIP32 hierarchical deterministic keys."""

import struct
from dataclasses import dataclass, replace
from typing import Optional

from .crypto import hmac_sha512, hash160
from .secp256k1 import get_public_key, private_add, public_add_tweak, is_valid_private_key
from .encoding import base58check_encode

HARDENED = 0x80000000


@dataclass
class Node:
    depth: int
    index: int
    parent_fingerprint: bytes
    chain_code: bytes
    private_key: Optional[bytes]
    public_key: bytes


def from_seed(seed: bytes) -> Node:
    if not 16 <= len(seed) <= 64:
        raise ValueError("seed must be 16 to 64 bytes")
    I = hmac_sha512(b"Bitcoin seed", seed)
    if not is_valid_private_key(I[:32]):
        raise ValueError("invalid master key")
    return Node(0, 0, b"\x00" * 4, I[32:], I[:32], get_public_key(I[:32]))


def from_public(public_key: bytes, chain_code: bytes) -> Node:
    return Node(0, 0, b"\x00" * 4, chain_code, None, public_key)


def fingerprint(node: Node) -> bytes:
    return hash160(node.public_key)[:4]


def derive_child(node: Node, index: int) -> Node:
    if not 0 <= index <= 0xFFFFFFFF:
        raise ValueError("invalid child index")
    if index >= HARDENED:
        if node.private_key is None:
            raise ValueError("cannot derive a hardened child from a public key")
        data = b"\x00" + node.private_key + struct.pack(">I", index)
    else:
        data = node.public_key + struct.pack(">I", index)
    I = hmac_sha512(node.chain_code, data)
    IL, IR = I[:32], I[32:]
    if node.private_key is not None:
        priv = private_add(node.private_key, IL)
        pub = get_public_key(priv)
    else:
        priv, pub = None, public_add_tweak(node.public_key, IL)
    return Node(node.depth + 1, index, fingerprint(node), IR, priv, pub)


def derive_path(node: Node, path: str) -> Node:
    parts = path.split("/")
    if parts[0] != "m":
        raise ValueError("path must start with m")
    for p in parts[1:]:
        hard = p.endswith("'") or p.endswith("h")
        num = int(p[:-1] if hard else p)
        if not 0 <= num < HARDENED:
            raise ValueError("invalid path component " + p)
        node = derive_child(node, num + HARDENED if hard else num)
    return node


def neuter(node: Node) -> Node:
    return replace(node, private_key=None)


def serialize(node: Node, version: int, private: bool) -> str:
    key = b"\x00" + node.private_key if private else node.public_key
    return base58check_encode(struct.pack(">IB", version, node.depth) + node.parent_fingerprint + struct.pack(">I", node.index) + node.chain_code + key)
