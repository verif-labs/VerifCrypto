"""RFC 9381 ECVRF-P256-SHA256-TAI, with native PyCryptodome curve operations.

Protocol glue, including RFC 6979 nonce generation, is tested against Appendix B.1.
This prototype has not undergone independent cryptographic or side-channel review.
"""

import hashlib
import hmac

from Crypto.PublicKey import ECC

SUITE = b"\x01"
CURVE = "P-256"
ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)


def _encode_point(point) -> bytes:
    if point.is_point_at_infinity():
        return b"\x00"
    return bytes([2 + (int(point.y) & 1)]) + int(point.x).to_bytes(32, "big")


def _decode_point(raw: bytes):
    if len(raw) != 33 or raw[0] not in (2, 3):
        raise ValueError("Invalid compressed P-256 point")
    # The native library validates the on-curve equation and coordinate encoding.
    # P-256 has cofactor one, so every non-infinity curve point is in the subgroup.
    point = ECC.import_key(raw, curve_name=CURVE).pointQ
    if point.is_point_at_infinity() or _encode_point(point) != raw:
        raise ValueError("Invalid P-256 point")
    return point


def validate_public_key(public_key: bytes) -> None:
    _decode_point(public_key)


def _scalar(secret_key: bytes) -> int:
    if len(secret_key) != 32:
        raise ValueError("Invalid P-256 secret length")
    value = int.from_bytes(secret_key, "big")
    if not 1 <= value < ORDER:
        raise ValueError("Invalid P-256 secret scalar")
    return value


def generate_keypair() -> tuple[bytes, bytes]:
    key = ECC.generate(curve=CURVE)
    return int(key.d).to_bytes(32, "big"), _encode_point(key.pointQ)


def public_key_for(secret_key: bytes) -> bytes:
    return _encode_point(ECC.construct(curve=CURVE, d=_scalar(secret_key)).pointQ)


def _encode_to_curve(public_key: bytes, alpha: bytes):
    for counter in range(256):
        digest = hashlib.sha256(
            SUITE + b"\x01" + public_key + alpha + bytes([counter]) + b"\x00"
        ).digest()
        try:
            return _decode_point(b"\x02" + digest)
        except ValueError:
            continue
    raise ValueError("ECVRF hash-to-curve exhausted")


def _nonce(secret_key: bytes, h_string: bytes) -> int:
    # RFC 6979 section 3.2, SHA-256, qlen = holen = 256 bits.
    # bits2octets reduces the digest modulo the P-256 group order.
    reduced = (int.from_bytes(hashlib.sha256(h_string).digest(), "big") % ORDER).to_bytes(32, "big")
    seed = secret_key + reduced
    k = bytes(32)
    v = b"\x01" * 32
    k = hmac.digest(k, v + b"\x00" + seed, "sha256")
    v = hmac.digest(k, v, "sha256")
    k = hmac.digest(k, v + b"\x01" + seed, "sha256")
    v = hmac.digest(k, v, "sha256")
    while True:
        v = hmac.digest(k, v, "sha256")
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < ORDER:
            return candidate
        k = hmac.digest(k, v + b"\x00", "sha256")
        v = hmac.digest(k, v, "sha256")


def _challenge(*points) -> bytes:
    return hashlib.sha256(
        SUITE + b"\x02" + b"".join(_encode_point(point) for point in points) + b"\x00"
    ).digest()[:16]


def _output(gamma) -> bytes:
    return hashlib.sha256(SUITE + b"\x03" + _encode_point(gamma) + b"\x00").digest()


def _base_mul(scalar: int):
    # ECC.construct rejects a zero scalar; zero is legitimate during verification.
    if scalar == 0:
        return ECC.construct(curve=CURVE, d=1).pointQ * 0
    return ECC.construct(curve=CURVE, d=scalar).pointQ


def prove(secret_key: bytes, alpha: bytes) -> tuple[bytes, bytes]:
    """Return (beta, pi) for the public input alpha."""
    x = _scalar(secret_key)
    y = _base_mul(x)
    h = _encode_to_curve(_encode_point(y), alpha)
    gamma = h * x
    k = _nonce(secret_key, _encode_point(h))
    c = _challenge(y, h, gamma, _base_mul(k), h * k)
    s = (k + int.from_bytes(c, "big") * x) % ORDER
    return _output(gamma), _encode_point(gamma) + c + s.to_bytes(32, "big")


def verify(public_key: bytes, alpha: bytes, proof: bytes) -> bytes:
    """Return the unique VRF output on success; raise ValueError on failure."""
    if len(proof) != 81:
        raise ValueError("Invalid ECVRF proof length")
    y = _decode_point(public_key)
    gamma = _decode_point(proof[:33])
    challenge = proof[33:49]
    c = int.from_bytes(challenge, "big")
    s = int.from_bytes(proof[49:], "big")
    if s >= ORDER:
        raise ValueError("Invalid ECVRF response scalar")
    h = _encode_to_curve(public_key, alpha)
    u = _base_mul(s) + -(y * c)
    v = h * s + -(gamma * c)
    if not hmac.compare_digest(challenge, _challenge(y, h, gamma, u, v)):
        raise ValueError("Invalid ECVRF proof")
    return _output(gamma)
