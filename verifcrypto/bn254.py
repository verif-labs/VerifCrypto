"""Evmnet BLS verification: RFC 9380 SVDW on BN254 with legacy Keccak.

The pairing/group operations use py-ecc. The public hash-to-curve procedure
follows RFC 9380 sections 5.3.1 and 6.6.1 and drand's BN254 ciphersuite.
"""

from functools import lru_cache

from Crypto.Hash import keccak
from py_ecc.optimized_bn128 import (
    FQ,
    FQ2,
    FQ12,
    G2,
    add,
    b,
    b2,
    curve_order,
    field_modulus,
    final_exponentiate,
    is_inf,
    is_on_curve,
    multiply,
    neg,
    pairing,
)

DST = b"BLS_SIG_BN254G1_XMD:KECCAK-256_SVDW_RO_NUL_"
P = field_modulus


def keccak256(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=data).digest()


def _expand(message: bytes, dst: bytes) -> bytes:
    """XMD with Keccak-256 (136-byte rate), producing 96 bytes."""
    domain = dst + bytes([len(dst)])
    b0 = keccak256(bytes(136) + message + b"\x00\x60\x00" + domain)
    block = keccak256(b0 + b"\x01" + domain)
    blocks = [block]
    for i in (2, 3):
        block = keccak256(
            bytes(a ^ b for a, b in zip(b0, block, strict=True)) + bytes([i]) + domain
        )
        blocks.append(block)
    return b"".join(blocks)


def _sqrt(x):
    y = pow(x, (P + 1) // 4, P)
    return y if y * y % P == x % P else None


# RFC 9380 SVDW constants for y^2=x^3+3, Z=1; choose even c3.
C1 = 4
C2 = -pow(2, -1, P) % P
_C3 = _sqrt(-12)
C3 = _C3 if _C3 % 2 == 0 else P - _C3
C4 = -16 * pow(3, -1, P) % P


def _map(u):
    v = u * u * C1 % P
    a, d = (1 - v) % P, (1 + v) % P
    inv = pow(a * d % P, P - 2, P)  # inv0
    w = u * a * inv * C3 % P
    candidates = ((C2 - w) % P, (C2 + w) % P, (1 + C4 * (d * d * inv % P) ** 2) % P)
    for x in candidates:
        y = _sqrt((x**3 + 3) % P)
        if y is not None:
            if y % 2 != u % 2:
                y = -y % P
            return FQ(x), FQ(y), FQ.one()
    raise ValueError("Invalid SVDW mapping")


def hash_to_g1(message: bytes, dst: bytes = DST):
    expanded = _expand(message, dst)
    u, v = (int.from_bytes(expanded[i : i + 48], "big") % P for i in (0, 48))
    return add(_map(u), _map(v))  # G1 has cofactor one.


def _coordinates(data, size):
    if len(data) != 32 * size:
        raise ValueError("Invalid BN254 point length")
    parts = [int.from_bytes(data[i : i + 32], "big") for i in range(0, len(data), 32)]
    if not any(parts) or any(x >= P for x in parts):
        raise ValueError("Noncanonical or infinite BN254 point")
    return parts


@lru_cache(maxsize=4)
def _public_key(raw):
    a, c, d, e = _coordinates(raw, 4)
    # Kyber serializes Fp2 imaginary coefficient before real.
    point = FQ2([c, a]), FQ2([e, d]), FQ2.one()
    if not is_on_curve(point, b2) or not is_inf(multiply(point, curve_order)):
        raise ValueError("Invalid BN254 G2 subgroup")
    return point


@lru_cache(maxsize=256)
def verify_signature(public_key: bytes, round_number: int, signature: bytes):
    x, y = _coordinates(signature, 2)
    point = FQ(x), FQ(y), FQ.one()
    if not is_on_curve(point, b):
        raise ValueError("Invalid BN254 G1 point")
    hashed = hash_to_g1(keccak256(round_number.to_bytes(8, "big")))
    if is_inf(hashed):
        raise ValueError("Invalid hash-to-curve result")
    product = pairing(G2, point, final_exponentiate=False) * pairing(
        _public_key(public_key), neg(hashed), final_exponentiate=False
    )
    if final_exponentiate(product) != FQ12.one():
        raise ValueError("Invalid BN254 BLS signature")
