"""Versioned deterministic commitments and unbiased integer derivation."""

import hashlib
import hmac
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from verifcrypto.drand import (
    CHAIN_HASH,
    MAX_SAFE_INTEGER,
    Beacon,
    round_time_ms,
    verify_beacon,
)

ALGORITHM = "sha256-rejection-v1"
DOMAIN = b"verifrand:integer:v1\x00"
SPACE = 1 << 256


class DrawRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    context: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$")
    min: int = Field(ge=-MAX_SAFE_INTEGER, le=MAX_SAFE_INTEGER)
    max: int = Field(ge=-MAX_SAFE_INTEGER, le=MAX_SAFE_INTEGER)
    round: int = Field(ge=1, le=MAX_SAFE_INTEGER)

    @model_validator(mode="after")
    def check_range(self):
        if self.min > self.max:
            raise ValueError("min must not exceed max")
        return self


def canonical_request(request: DrawRequest) -> bytes:
    payload = {
        **request.model_dump(),
        "algorithm": ALGORITHM,
        "chain_hash": CHAIN_HASH,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


def commitment(request: DrawRequest) -> str:
    return hashlib.sha256(canonical_request(request)).hexdigest()


def derive_integer(request: DrawRequest, randomness: bytes) -> int:
    """Convert 32 verified random bytes to an integer using rejection sampling."""
    if len(randomness) != 32:
        raise ValueError("Expected 32 randomness bytes")
    seed = DOMAIN + bytes.fromhex(commitment(request)) + randomness
    return sample_integer(request.min, request.max, seed)


def sample_integer(minimum: int, maximum: int, seed: bytes) -> int:
    """Version-independent rejection loop; the caller provides a domain-separated seed."""
    width = maximum - minimum + 1
    if not 1 <= width <= SPACE:
        raise ValueError("Invalid integer range")
    limit = SPACE - SPACE % width
    for counter in range(1 << 64):
        digest = hashlib.sha256(seed + counter.to_bytes(8, "big")).digest()
        candidate = int.from_bytes(digest, "big")
        if candidate < limit:
            return minimum + candidate % width
    raise RuntimeError("Rejection counter exhausted")


class Receipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    id: str = Field(pattern=r"^[0-9a-f]{64}$")
    index: int = Field(ge=1)
    request: DrawRequest
    chain_hash: str = CHAIN_HASH
    algorithm: str = ALGORITHM
    scheduled_at_ms: int
    committed_at_ms: int  # Server assertion, NOT an independent timestamp.


class Proof(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    receipt: Receipt
    beacon: Beacon
    result: int


class DrawStatus(BaseModel):
    status: Literal["pending", "complete"]
    receipt: Receipt
    proof: Proof | None = None


def verify_receipt(receipt: Receipt) -> None:
    if receipt.chain_hash != CHAIN_HASH or receipt.algorithm != ALGORITHM:
        raise ValueError("Unsupported chain or algorithm")
    if not hmac.compare_digest(receipt.id, commitment(receipt.request)):
        raise ValueError("Invalid commitment")
    if receipt.scheduled_at_ms != round_time_ms(receipt.request.round):
        raise ValueError("Invalid scheduled time")
    if not 0 <= receipt.committed_at_ms < receipt.scheduled_at_ms:
        raise ValueError("Invalid claimed commitment time")


def verify_proof(proof: Proof, expected_request: DrawRequest | None = None) -> int:
    """Verify cryptographic consistency; does not prove when a receipt was observed."""
    verify_receipt(proof.receipt)
    request = proof.receipt.request
    if expected_request is not None and request != expected_request:
        raise ValueError("Request does not match expected commitment")
    verify_beacon(proof.beacon, request.round)
    result = derive_integer(request, bytes.fromhex(proof.beacon.randomness))
    if result != proof.result:
        raise ValueError("Result does not match derivation")
    return result
