import hashlib

import pytest
from pydantic import ValidationError

from verifcrypto import protocol
from verifcrypto.drand import GENESIS_MS, MAX_SAFE_INTEGER
from verifcrypto.protocol import (
    DrawRequest,
    Proof,
    Receipt,
    canonical_request,
    commitment,
    derive_integer,
    verify_proof,
)


def test_vector(beacon):
    request = DrawRequest(context="test:game:roll-1", min=1, max=6, round=1)
    # Independent canonical serialization and digest.
    expected = (
        b'{"algorithm":"sha256-rejection-v1",'
        b'"chain_hash":"52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",'
        b'"context":"test:game:roll-1","max":6,"min":1,"round":1}'
    )
    assert canonical_request(request) == expected
    assert commitment(request) == hashlib.sha256(expected).hexdigest()
    assert commitment(request) == "1e014d7772877d229dda9ca5e8831c1c3d286e0c13301e420e4e578ccc487851"
    value = derive_integer(request, bytes.fromhex(beacon.randomness))
    assert value == 3
    receipt = Receipt(
        id=commitment(request),
        index=1,
        request=request,
        scheduled_at_ms=GENESIS_MS,
        committed_at_ms=GENESIS_MS - 1000,
    )
    proof = Proof(receipt=receipt, beacon=beacon, result=value)
    assert verify_proof(proof, request) == value
    with pytest.raises(ValueError):
        verify_proof(proof.model_copy(update={"result": value % 6 + 1}))
    with pytest.raises(ValueError):
        verify_proof(proof, request.model_copy(update={"context": "different"}))
    with pytest.raises(ValueError):
        verify_proof(
            proof.model_copy(update={"receipt": receipt.model_copy(update={"algorithm": "other"})})
        )


@pytest.mark.parametrize(
    "lo,hi", [(1, 6), (-100, -1), (7, 7), (-MAX_SAFE_INTEGER, MAX_SAFE_INTEGER)]
)
def test_ranges(lo, hi):
    for i in range(50):
        request = DrawRequest(context=f"test:{i}", min=lo, max=hi, round=1)
        value = derive_integer(request, i.to_bytes(32, "big"))
        assert lo <= value <= hi


def test_rejection_path(monkeypatch):
    original = hashlib.sha256
    counters = []

    def digest(payload):
        if payload.startswith(protocol.DOMAIN):
            counters.append(int.from_bytes(payload[-8:], "big"))

            # 2**256 - 1 is rejected for width six; candidate 4 maps to 5.
            class Fake:
                def digest(self):
                    return (protocol.SPACE - 1 if counters[-1] == 0 else 4).to_bytes(32, "big")

            return Fake()
        return original(payload)

    monkeypatch.setattr(protocol.hashlib, "sha256", digest)
    assert derive_integer(DrawRequest(context="test", min=1, max=6, round=1), b"\x00" * 32) == 5
    assert counters == [0, 1]


@pytest.mark.parametrize(
    "overrides",
    [
        {"min": 7},
        {"round": 0},
        {"min": True},
        {"max": MAX_SAFE_INTEGER + 1},
        {"context": "bad context"},
        {"extra": "field"},
    ],
)
def test_invalid_requests(overrides):
    with pytest.raises(ValidationError):
        DrawRequest.model_validate({"context": "test", "min": 1, "max": 6, "round": 1} | overrides)
