import hashlib

import pytest
from py_arkworks_bls12381 import G1Point
from py_ecc.bls.g2_primitives import G1_to_pubkey, pubkey_to_G1, signature_to_G2, subgroup_check
from py_ecc.bls.hash_to_curve import hash_to_G1
from py_ecc.optimized_bls12_381 import G2, pairing

from verifcrypto.drand import (
    DEFAULT_MARGIN_MS,
    DST,
    GENESIS_MS,
    PUBLIC_KEY,
    Beacon,
    BeaconError,
    future_round,
    round_time_ms,
    verify_beacon,
)


def test_real_quicknet_signature(beacon):
    verify_beacon(beacon, 1)


def test_wrong_round(beacon):
    with pytest.raises(BeaconError):
        verify_beacon(beacon, 2)
    with pytest.raises(BeaconError):
        verify_beacon(beacon.model_copy(update={"round": 2}), 2)


def test_tampered_randomness(beacon):
    with pytest.raises(BeaconError):
        verify_beacon(beacon.model_copy(update={"randomness": "00" * 32}), 1)


@pytest.mark.parametrize(
    "signature",
    [
        "c0" + "00" * 47,  # Infinity
        "80" + "00" * 47,  # Point at x=0, outside the prime-order subgroup
        "00" * 48,  # Invalid encoding
        "e0" + "00" * 47,  # Noncanonical infinity
        "9f" + "ff" * 47,  # x exceeds the field modulus
        G1_to_pubkey(hash_to_G1(b"not the signed message", DST, hashlib.sha256)).hex(),
    ],
)
def test_bad_signature_with_correct_digest(beacon, signature):
    changed = beacon.model_copy(
        update={
            "signature": signature,
            "randomness": hashlib.sha256(bytes.fromhex(signature)).hexdigest(),
        }
    )
    with pytest.raises(BeaconError):
        verify_beacon(changed, 1)


def test_round_boundaries():
    assert round_time_ms(1) == GENESIS_MS
    assert round_time_ms(2) == GENESIS_MS + 3000
    assert future_round(GENESIS_MS, 0) == 2
    assert future_round(GENESIS_MS + 1999, 1000) == 2
    assert future_round(GENESIS_MS + 2000, 1000) == 3
    assert DEFAULT_MARGIN_MS == 250
    assert future_round(GENESIS_MS + 2749) == 2
    assert future_round(GENESIS_MS + 2750) == 3


def test_native_matches_reference(beacon):
    # Independent py-ecc implementation as a regression oracle in development.
    # The second historical vector is a genuine Quicknet round.
    other = Beacon(
        round=35105605,
        randomness="ad6e04a8a9092f851c72b029c734337252039494df23eb864fe0f44532a4c027",
        signature=(
            "93b9d13b0fc1cac01e4593563cc7c565fe187872ee0db3abb1d070c4397168504c"
            "367801a1eb58888c48feaa6ebe7c6c"
        ),
    )
    public_key = signature_to_G2(bytes.fromhex(PUBLIC_KEY))
    for value in (beacon, other):
        verify_beacon(value, value.round)
        signature = pubkey_to_G1(bytes.fromhex(value.signature))
        assert subgroup_check(signature)
        message = hashlib.sha256(value.round.to_bytes(8, "big")).digest()
        hashed = hash_to_G1(message, DST, hashlib.sha256)
        assert G1Point.hash_to_curve(message, DST).to_compressed_bytes() == G1_to_pubkey(hashed)
        assert pairing(G2, signature) == pairing(public_key, hashed)
