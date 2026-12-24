"""RFC 9381 Appendix B.1 interoperability and malformed-proof regressions."""

import pytest

from verifcrypto import vrf

KEY = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
PUBLIC = "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"


@pytest.mark.parametrize(
    "secret, public, alpha, expected_pi, expected_beta",
    [
        (
            KEY,
            PUBLIC,
            b"sample",
            "035b5c726e8c0e2c488a107c600578ee75cb702343c153cb1eb8dec77f4b5071b4a"
            "53f0a46f018bc2c56e58d383f2305e0975972c26feea0eb122fe7893c15af376b33"
            "edf7de17c6ea056d4d82de6bc02f",
            "a3ad7b0ef73d8fc6655053ea22f9bede8c743f08bbed3d38821f0e16474b505e",
        ),
        (
            KEY,
            PUBLIC,
            b"test",
            "034dac60aba508ba0c01aa9be80377ebd7562c4a52d74722e0abae7dc3080ddb56c"
            "19e067b15a8a8174905b13617804534214f935b94c2287f797e393eb0816969d864"
            "f37625b443f30f1a5a33f2b3c854",
            "a284f94ceec2ff4b3794629da7cbafa49121972671b466cab4ce170aa365f26d",
        ),
        (
            "2ca1411a41b17b24cc8c3b089cfd033f1920202a6c0de8abb97df1498d50d2c8",
            "03596375e6ce57e0f20294fc46bdfcfd19a39f8161b58695b3ec5b3d16427c274d",
            b"Example using ECDSA key from Appendix L.4.2 of ANSI.X9-62-2005",
            "03d03398bf53aa23831d7d1b2937e005fb0062cbefa06796579f2a1fc7e7b8c667d"
            "091c00b0f5c3619d10ecea44363b5a599cadc5b2957e223fec62e81f7b4825fc799"
            "a771a3d7334b9186bdbee87316b1",
            "90871e06da5caa39a3c61578ebb844de8635e27ac0b13e829997d0d95dd98c19",
        ),
    ],
)
def test_rfc_9381_vectors(secret, public, alpha, expected_pi, expected_beta):
    key = bytes.fromhex(secret)
    public_key = bytes.fromhex(public)
    assert vrf.public_key_for(key) == public_key
    beta, proof = vrf.prove(key, alpha)
    assert proof.hex() == expected_pi
    assert beta.hex() == expected_beta
    assert vrf.verify(public_key, alpha, bytes.fromhex(expected_pi)) == beta


def test_vrf_tampering():
    secret, public = vrf.generate_keypair()
    _, proof = vrf.prove(secret, b"input")
    _, other_public = vrf.generate_keypair()
    with pytest.raises(ValueError):
        vrf.verify(other_public, b"input", proof)
    with pytest.raises(ValueError):
        vrf.verify(public, b"changed", proof)
    with pytest.raises(ValueError):
        vrf.verify(public, b"input", proof[:-1])
    with pytest.raises(ValueError):
        vrf.verify(public, b"input", proof[:49] + vrf.ORDER.to_bytes(32, "big"))
    with pytest.raises(ValueError):
        vrf.verify(public, b"input", b"\x00" * 33 + proof[33:])
    with pytest.raises(ValueError):
        vrf.verify(public, b"input", proof[:40] + bytes([proof[40] ^ 1]) + proof[41:])


@pytest.mark.parametrize(
    "public",
    [
        b"\x00",
        b"\x00" * 33,
        b"\x02" + b"\xff" * 32,
    ],
)
def test_bad_public_key(public):
    with pytest.raises(ValueError):
        vrf.validate_public_key(public)
