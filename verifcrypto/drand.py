"""Pinned League of Entropy Quicknet and Evmnet (RFC 9380)."""

import hashlib
import hmac
from functools import lru_cache
from threading import Lock

from py_arkworks_bls12381 import GT, G1Point, G2Point
from pydantic import BaseModel, ConfigDict, Field, model_validator

from verifcrypto import bn254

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

EVMNET_HASH = "04f1e9062b8a81f848fded9c12306733282b2727ecced50032187751166ec8c3"
EVMNET_PUBLIC_KEY = (
    "07e1d1d335df83fa98462005690372c643340060d205306a9aa8106b6bd0b3820557"
    "ec32c2ad488e4d4f6008f89a346f18492092ccc0d594610de2732c8b808f0095685"
    "ae3a85ba243747b1b2f426049010f6b73a0cf1d389351d5aaaa1047f6297d3a4f9"
    "749b33eb2d904c9d9ebf17224150ddd7abd7567a9bec6c74480ee0b"
)
EVMNET_GENESIS_MS = 1727521075000
EVMNET_SCHEME = "bls-bn254-unchained-on-g1"
CHAINS = (CHAIN_HASH, EVMNET_HASH)
DEFAULT_SELECTION_MARGIN_MS = 500
_EVM_LOCK = Lock()


def chain_info(chain_hash: str) -> dict:
    if chain_hash == CHAIN_HASH:
        return {
            "name": "Quicknet",
            "hash": CHAIN_HASH,
            "public_key": PUBLIC_KEY,
            "scheme": SCHEME,
            "genesis_ms": GENESIS_MS,
            "period_ms": PERIOD_MS,
        }
    if chain_hash == EVMNET_HASH:
        return {
            "name": "Evmnet",
            "hash": EVMNET_HASH,
            "public_key": EVMNET_PUBLIC_KEY,
            "scheme": EVMNET_SCHEME,
            "genesis_ms": EVMNET_GENESIS_MS,
            "period_ms": PERIOD_MS,
        }
    raise ValueError("Unsupported drand chain")


class BeaconError(ValueError):
    """Invalid or unavailable beacon."""


class Beacon(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    round: int = Field(ge=1, le=MAX_SAFE_INTEGER)
    randomness: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature: str = Field(pattern=r"^(?:[0-9a-f]{96}|[0-9a-f]{128})$")


def round_time_ms(round_number: int, chain_hash: str = CHAIN_HASH) -> int:
    if type(round_number) is not int or not 1 <= round_number <= MAX_SAFE_INTEGER:
        raise ValueError("Invalid round")
    info = chain_info(chain_hash)
    return info["genesis_ms"] + (round_number - 1) * info["period_ms"]


def future_round(
    now_ms: int, margin_ms: int = DEFAULT_MARGIN_MS, chain_hash: str = CHAIN_HASH
) -> int:
    """First scheduled round strictly after now + margin."""
    if margin_ms < 0:
        raise ValueError("Negative margin")
    info = chain_info(chain_hash)
    return max(1, (now_ms + margin_ms - info["genesis_ms"]) // info["period_ms"] + 2)


def next_beacon(now_ms: int, margin_ms: int) -> tuple[str, int]:
    """Earliest scheduled beacon strictly after the cutoff, regardless of availability."""
    candidates = [(chain, future_round(now_ms, margin_ms, chain)) for chain in CHAINS]
    return min(
        candidates, key=lambda pair: (round_time_ms(pair[1], pair[0]), CHAINS.index(pair[0]))
    )


class BeaconSelection(BaseModel):
    """Immutable, auditable choice; IDs commit this full object."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    selected_at_ms: int = Field(ge=0, le=MAX_SAFE_INTEGER)
    margin_ms: int = Field(ge=250, le=6000)
    chain_hash: str
    round: int = Field(ge=1, le=MAX_SAFE_INTEGER)

    @model_validator(mode="after")
    def check_selection(self):
        if (self.chain_hash, self.round) != next_beacon(self.selected_at_ms, self.margin_ms):
            raise ValueError("Beacon is not the first eligible round")
        return self


def select_beacon(now_ms: int, margin_ms: int = DEFAULT_SELECTION_MARGIN_MS) -> BeaconSelection:
    chain, number = next_beacon(now_ms, margin_ms)
    return BeaconSelection(
        selected_at_ms=now_ms, margin_ms=margin_ms, chain_hash=chain, round=number
    )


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


def verify_beacon(beacon: Beacon, expected_round: int, chain_hash: str = CHAIN_HASH) -> None:
    """Raise on a wrong round, bad digest or invalid BLS signature."""
    if beacon.round != expected_round:
        raise BeaconError("Unexpected beacon round")
    signature = bytes.fromhex(beacon.signature)
    digest = hashlib.sha256(signature).hexdigest()
    if not hmac.compare_digest(digest, beacon.randomness):
        raise BeaconError("Randomness is not SHA-256(signature)")
    if chain_hash == CHAIN_HASH:
        _verify_signature(beacon.round, signature)
    elif chain_hash == EVMNET_HASH:
        try:
            # Serialize cache misses: simultaneous initial dice may share a beacon.
            with _EVM_LOCK:
                bn254.verify_signature(bytes.fromhex(EVMNET_PUBLIC_KEY), beacon.round, signature)
        except (ValueError, AssertionError, OverflowError) as exc:
            raise BeaconError("Invalid Evmnet BLS signature") from exc
    else:
        raise BeaconError("Unsupported drand chain")
