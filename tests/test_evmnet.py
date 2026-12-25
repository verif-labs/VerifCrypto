import hashlib

import pytest

from verifcrypto import drand, vrf
from verifcrypto.drand import (
    CHAIN_HASH,
    EVMNET_GENESIS_MS,
    EVMNET_HASH,
    Beacon,
    BeaconError,
    BeaconSelection,
    round_time_ms,
    select_beacon,
    verify_beacon,
)
from verifcrypto.session import (
    SessionAnchor,
    SessionDrawRequest,
    SessionReceipt,
    SessionRequest,
    make_session_proof,
    session_commitment,
    verify_session_proof,
)

# Public mainnet vector from drand-client/test/beacon-verification.test.ts.
BEACON = Beacon(
    round=6390578,
    signature=(
        "0d0d705983f50d6a2846e77d8d12a238f0be277a2307eb3e0"
        "d5206dc6765b0f91f04e596e3b28295086e8fda9047d40d37"
        "f7c2d8fb2f6686839101692e4f5f13"
    ),
    randomness="466262e8cb50407310fa05024bff96e52a8c701e7f6b209ac5cdbdf01cf903f2",
)


def test_mainnet_evmnet_signature_and_session():
    verify_beacon(BEACON, BEACON.round, EVMNET_HASH)
    with pytest.raises(BeaconError):
        verify_beacon(BEACON, BEACON.round, CHAIN_HASH)
    wrong = BEACON.model_copy(update={"round": BEACON.round + 1})
    with pytest.raises(BeaconError):
        verify_beacon(wrong, wrong.round, EVMNET_HASH)
    key, public = vrf.generate_keypair()
    req = SessionRequest(
        context="evmnet:mainnet-vector", round=BEACON.round, chain_hash=EVMNET_HASH
    )
    scheduled = round_time_ms(req.round, EVMNET_HASH)
    receipt = SessionReceipt(
        id=session_commitment(req, public.hex()),
        index=1,
        request=req,
        public_key=public.hex(),
        chain_hash=EVMNET_HASH,
        committed_at_ms=scheduled - 1000,
        scheduled_at_ms=scheduled,
    )
    anchor = SessionAnchor(receipt=receipt, beacon=BEACON)
    draw = SessionDrawRequest(index=1, min=1, max=6)
    proof = make_session_proof(anchor, draw, key)
    assert verify_session_proof(proof) == proof.result
    invalid = anchor.model_copy(
        update={"receipt": receipt.model_copy(update={"chain_hash": CHAIN_HASH})}
    )
    with pytest.raises(ValueError):
        make_session_proof(invalid, draw, key)


def test_evmnet_rejects_noncanonical_point():
    sig = drand.bn254.P.to_bytes(32, "big") + bytes(32)
    bad = Beacon(
        round=BEACON.round, signature=sig.hex(), randomness=hashlib.sha256(sig).hexdigest()
    )
    with pytest.raises(BeaconError):
        verify_beacon(bad, bad.round, EVMNET_HASH)


def test_first_eligible_future_beacon():
    t = EVMNET_GENESIS_MS + 300_000 - 1000  # Quicknet at t; Evmnet at t+1000.
    for now, expected, time in [
        (t - 501, CHAIN_HASH, t),
        (t - 500, EVMNET_HASH, t + 1000),
        (t, EVMNET_HASH, t + 1000),
        (t + 500, CHAIN_HASH, t + 3000),
        (t + 3000, EVMNET_HASH, t + 4000),
    ]:
        selected = select_beacon(now)
        assert selected.chain_hash == expected
        assert round_time_ms(selected.round, selected.chain_hash) == time
    selection = select_beacon(t).model_dump()
    selection["round"] += 1
    with pytest.raises(ValueError, match="first eligible"):
        BeaconSelection.model_validate(selection)
