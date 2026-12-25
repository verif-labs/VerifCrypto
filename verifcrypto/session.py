"""Versioned session commitment, drand anchor, and per-index VRF proofs."""

import hashlib
import hmac
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from verifcrypto import vrf
from verifcrypto.drand import (
    CHAIN_HASH,
    CHAINS,
    MAX_SAFE_INTEGER,
    Beacon,
    round_time_ms,
    verify_beacon,
)
from verifcrypto.protocol import sample_integer

SESSION_ALGORITHM = "ecvrf-p256-sha256-tai-rejection-v1"
SESSION_DOMAIN = b"verifrand:session-integer:v1\x00"


def canonical_bytes(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


class SessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    context: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$")
    round: int = Field(ge=1, le=MAX_SAFE_INTEGER)
    chain_hash: str = CHAIN_HASH

    @model_validator(mode="after")
    def known_chain(self):
        if self.chain_hash not in CHAINS:
            raise ValueError("Unsupported session chain")
        return self


class SessionReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    id: str = Field(pattern=r"^[0-9a-f]{64}$")
    index: int = Field(ge=1)
    request: SessionRequest
    public_key: str = Field(pattern=r"^(02|03)[0-9a-f]{64}$")
    chain_hash: str = CHAIN_HASH
    algorithm: str = SESSION_ALGORITHM
    scheduled_at_ms: int
    committed_at_ms: int  # Server assertion, not an independent timestamp.


class SessionAnchor(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    receipt: SessionReceipt
    beacon: Beacon


class SessionDrawRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    index: int = Field(ge=1, le=MAX_SAFE_INTEGER)
    min: int = Field(ge=-MAX_SAFE_INTEGER, le=MAX_SAFE_INTEGER)
    max: int = Field(ge=-MAX_SAFE_INTEGER, le=MAX_SAFE_INTEGER)

    @model_validator(mode="after")
    def check_range(self):
        if self.min > self.max:
            raise ValueError("min must not exceed max")
        return self


class SessionDrawProof(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    anchor: SessionAnchor
    request: SessionDrawRequest
    vrf_output: str = Field(pattern=r"^[0-9a-f]{64}$")
    vrf_proof: str = Field(pattern=r"^[0-9a-f]{162}$")
    result: int


class SessionStatus(BaseModel):
    status: Literal["pending", "ready"]
    receipt: SessionReceipt
    anchor: SessionAnchor | None = None
    next_index: int = Field(ge=1)


def session_commitment(request: SessionRequest, public_key: str) -> str:
    payload = {
        **request.model_dump(exclude={"chain_hash"}),
        "public_key": public_key,
        "chain_hash": request.chain_hash,
        "algorithm": SESSION_ALGORITHM,
    }
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def verify_session_receipt(receipt: SessionReceipt) -> None:
    if receipt.chain_hash != receipt.request.chain_hash or receipt.algorithm != SESSION_ALGORITHM:
        raise ValueError("Unsupported session chain or algorithm")
    vrf.validate_public_key(bytes.fromhex(receipt.public_key))
    if not hmac.compare_digest(receipt.id, session_commitment(receipt.request, receipt.public_key)):
        raise ValueError("Invalid session commitment")
    if receipt.scheduled_at_ms != round_time_ms(receipt.request.round, receipt.chain_hash):
        raise ValueError("Invalid session round time")
    if not 0 <= receipt.committed_at_ms < receipt.scheduled_at_ms:
        raise ValueError("Invalid claimed session commitment time")


def verify_session_anchor(anchor: SessionAnchor, expected: SessionReceipt | None = None) -> None:
    verify_session_receipt(anchor.receipt)
    if expected is not None and anchor.receipt != expected:
        raise ValueError("Session receipt changed")
    verify_beacon(anchor.beacon, anchor.receipt.request.round, anchor.receipt.chain_hash)


def draw_input(anchor: SessionAnchor, request: SessionDrawRequest) -> bytes:
    return canonical_bytes(
        {
            **request.model_dump(),
            "session_id": anchor.receipt.id,
            "round": anchor.receipt.request.round,
            "chain_hash": anchor.receipt.chain_hash,
            "randomness": anchor.beacon.randomness,
            "algorithm": SESSION_ALGORITHM,
        }
    )


def derive_session_result(request: SessionDrawRequest, alpha: bytes, beta: bytes) -> int:
    if len(beta) != 32:
        raise ValueError("Invalid VRF output")
    seed = SESSION_DOMAIN + hashlib.sha256(alpha).digest() + beta
    return sample_integer(request.min, request.max, seed)


def make_session_proof(
    anchor: SessionAnchor, request: SessionDrawRequest, secret_key: bytes
) -> SessionDrawProof:
    verify_session_anchor(anchor)
    if not hmac.compare_digest(vrf.public_key_for(secret_key).hex(), anchor.receipt.public_key):
        raise ValueError("Stored secret does not match committed public key")
    alpha = draw_input(anchor, request)
    beta, proof = vrf.prove(secret_key, alpha)
    return SessionDrawProof(
        anchor=anchor,
        request=request,
        vrf_output=beta.hex(),
        vrf_proof=proof.hex(),
        result=derive_session_result(request, alpha, beta),
    )


def verify_session_proof(
    proof: SessionDrawProof,
    expected_anchor: SessionAnchor | None = None,
    expected_request: SessionDrawRequest | None = None,
) -> int:
    verify_session_anchor(proof.anchor)
    if expected_anchor is not None and proof.anchor != expected_anchor:
        raise ValueError("Session anchor differs from expected session")
    if expected_request is not None and proof.request != expected_request:
        raise ValueError("Draw index or bounds differ from expected request")
    alpha = draw_input(proof.anchor, proof.request)
    beta = vrf.verify(
        bytes.fromhex(proof.anchor.receipt.public_key), alpha, bytes.fromhex(proof.vrf_proof)
    )
    if not hmac.compare_digest(beta.hex(), proof.vrf_output):
        raise ValueError("VRF output mismatch")
    result = derive_session_result(proof.request, alpha, beta)
    if result != proof.result:
        raise ValueError("Session draw result mismatch")
    return result
