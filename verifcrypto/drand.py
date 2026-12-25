"""Pinned League of Entropy Quicknet, BLS signatures on G1 (RFC 9380)."""

import hashlib
import hmac
from functools import lru_cache

from py_arkworks_bls12381 import GT, G1Point, G2Point
from pydantic import BaseModel, ConfigDict, Field

CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
PUBLIC_KEY = (
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c"
    "4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5"
    "ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"
)
GENESIS_MS = 1692803367000
PERIOD_MS = 3000
DEFAULT_MARGIN_MS = 250
# Standard compressed BLS12-381 G2 generator (IETF BLS serialization).
G2_GENERATOR = bytes.fromhex(
    "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334"
    "cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47"
    "ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
)
SCHEME = "bls-unchained-g1-rfc9380"
DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"
MAX_SAFE_INTEGER = 2**53 - 1


class BeaconError(ValueError):
    """Invalid or unavailable beacon."""


class Beacon(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    round: int = Field(ge=1, le=MAX_SAFE_INTEGER)
    randomness: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature: str = Field(pattern=r"^[0-9a-f]{96}$")


def round_time_ms(round_number: int) -> int:
    if type(round_number) is not int or not 1 <= round_number <= MAX_SAFE_INTEGER:
        raise ValueError("Invalid round")
    return GENESIS_MS + (round_number - 1) * PERIOD_MS


def future_round(now_ms: int, margin_ms: int = DEFAULT_MARGIN_MS) -> int:
    """First scheduled round strictly after now + margin."""
    if margin_ms < 0:
        raise ValueError("Negative margin")
    return max(1, (now_ms + margin_ms - GENESIS_MS) // PERIOD_MS + 2)


@lru_cache(maxsize=1)
def _public_key_and_generator():
    # Use checked decompression, and independently enforce subgroup membership,
    # non-infinity and canonical encoding of the pinned G2 points.
    key_bytes = bytes.fromhex(PUBLIC_KEY)
    public_key = G2Point.from_compressed_bytes(key_bytes)
    generator = G2Point.from_compressed_bytes(G2_GENERATOR)
    if (
        public_key == G2Point.identity()
        or not public_key.is_in_subgroup()
        or public_key.to_compressed_bytes() != key_bytes
        or generator != G2Point()
        or not generator.is_in_subgroup()
        or generator.to_compressed_bytes() != G2_GENERATOR
    ):
        raise BeaconError("Invalid pinned public key or generator")
    return public_key, generator


@lru_cache(maxsize=256)
def _verify_signature(round_number: int, signature: bytes) -> None:
    try:
        # Quicknet signatures are compressed G1 points. Never use unchecked
        # decompression. Reject infinity, noncanonical encodings and points
        # outside the prime-order subgroup before evaluating the pairing.
        if len(signature) != 48:
            raise BeaconError("Invalid G1 signature length")
        point = G1Point.from_compressed_bytes(signature)
        if (
            point == G1Point.identity()
            or not point.is_in_subgroup()
            or point.to_compressed_bytes() != signature
        ):
            raise BeaconError("Invalid G1 signature point")
        message = hashlib.sha256(round_number.to_bytes(8, "big")).digest()
        hashed = G1Point.hash_to_curve(message, DST)
        public_key, generator = _public_key_and_generator()
        # e(signature, generator) == e(H(message), public_key).
        # Arkworks checks the product of the pairings against the identity.
        if not GT.pairing_check([point, -hashed], [generator, public_key]):
            raise BeaconError("Invalid BLS signature")
    except (ValueError, AssertionError, OverflowError) as exc:
        raise BeaconError("Invalid BLS signature") from exc


def verify_beacon(beacon: Beacon, expected_round: int) -> None:
    """Raise on a wrong round, bad digest or invalid BLS signature."""
    if beacon.round != expected_round:
        raise BeaconError("Unexpected beacon round")
    signature = bytes.fromhex(beacon.signature)
    digest = hashlib.sha256(signature).hexdigest()
    if not hmac.compare_digest(digest, beacon.randomness):
        raise BeaconError("Randomness is not SHA-256(signature)")
    _verify_signature(beacon.round, signature)
