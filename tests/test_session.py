import pytest

from verifcrypto import vrf
from verifcrypto.drand import GENESIS_MS
from verifcrypto.session import (
    SessionAnchor,
    SessionDrawRequest,
    SessionReceipt,
    SessionRequest,
    make_session_proof,
    session_commitment,
    verify_session_proof,
)

REQUEST = {"context": "parchis:game1", "round": 1}


@pytest.fixture
def anchor_and_key(beacon):
    secret, public = vrf.generate_keypair()
    request = SessionRequest.model_validate(REQUEST)
    public_hex = public.hex()
    receipt = SessionReceipt(
        id=session_commitment(request, public_hex),
        index=1,
        request=request,
        public_key=public_hex,
        committed_at_ms=GENESIS_MS - 500,
        scheduled_at_ms=GENESIS_MS,
    )
    return SessionAnchor(receipt=receipt, beacon=beacon), secret


def test_session_proof_tampering(anchor_and_key):
    anchor, secret = anchor_and_key
    request = SessionDrawRequest(index=1, min=1, max=6)
    proof = make_session_proof(anchor, request, secret)
    assert proof == make_session_proof(anchor, request, secret)
    assert verify_session_proof(proof, anchor, request) == proof.result
    for changes in (
        {"result": proof.result % 6 + 1},
        {"vrf_output": "00" * 32},
        {"vrf_proof": "00" * 81},
        {"request": request.model_copy(update={"index": 2})},
        {"request": request.model_copy(update={"max": 8})},
        {
            "anchor": anchor.model_copy(
                update={"receipt": anchor.receipt.model_copy(update={"id": "00" * 32})}
            )
        },
        {
            "anchor": anchor.model_copy(
                update={"beacon": anchor.beacon.model_copy(update={"round": 2})}
            )
        },
    ):
        with pytest.raises(ValueError):
            verify_session_proof(proof.model_copy(update=changes))
    with pytest.raises(ValueError):
        verify_session_proof(proof, expected_request=request.model_copy(update={"index": 2}))
    other_secret, _ = vrf.generate_keypair()
    with pytest.raises(ValueError):
        make_session_proof(anchor, request, other_secret)


def test_same_session_multiple_ranges(anchor_and_key):
    anchor, secret = anchor_and_key
    for i, (low, high) in enumerate([(7, 7), (-100, 100), (1, 20)], start=1):
        request = SessionDrawRequest(index=i, min=low, max=high)
        proof = make_session_proof(anchor, request, secret)
        assert low <= verify_session_proof(proof, anchor, request) <= high
