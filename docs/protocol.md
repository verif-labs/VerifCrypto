# VerifRand integer protocol v1

## Trust anchor and scheduling

Provider: League of Entropy drand Quicknet, scheme
`bls-unchained-g1-rfc9380`. Chain hash:
`52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`.
The G2 public key is pinned in the implementation and published in the
[official Quicknet announcement](https://docs.drand.love/blog/2023/10/16/quicknet-is-live/).
Round 1 is scheduled at Unix time 1692803367 (seconds); round r at
1692803367 + 3*(r-1). The client picks a strictly future round before the request.
The local clock must be synchronized; the reference client allows a 250 ms
margin by default (configurable via `--margin-ms`) and rejects a receipt observed
at or after the scheduled time. No automatic replacement is permitted.

## Request and commitment

The client sends JSON with `context`, `min`, `max`, and `round`. Contexts
are unique public ASCII identifiers (1–160 characters; first character
alphanumeric, subsequent characters alphanumeric or one of `_.:/-`).
Bounds are inclusive integers within ±(2^53-1) with min <= max.
Rounds are positive integers <= 2^53-1.

Canonical request bytes are ASCII JSON with the keys in ascending ASCII
lexicographic order, no whitespace, base-10 integers without leading zeros,
and these exact six fields (no additional fields):

```json
{"algorithm":"sha256-rejection-v1","chain_hash":"52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971","context":"test:game:roll-1","max":6,"min":1,"round":1}
```

The ID is the lowercase hexadecimal SHA-256 of those bytes. The receipt adds
a ledger index, the scheduled round time in Unix milliseconds and the server's
claimed commit time in Unix milliseconds. The latter is not a trusted timestamp.
Clients must retain the receipt and independently observe it before the round.

## Beacon validation

Race Quicknet HTTP relays for the exact round and use the first valid beacon;
never select a different round. Decode the 48-byte compressed
G1 signature and the pinned 96-byte compressed G2 public key. Reject invalid
encodings, infinity and points outside the correct prime-order subgroup.
Verify the BLS signature on SHA-256(round encoded as an unsigned 8-byte
big-endian integer), using RFC 9380 hash-to-G1 with SHA-256 and DST
`BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_`.
Check that the 32-byte randomness equals SHA-256(signature bytes).
Reject mismatched rounds, even if their BLS signatures are valid. The runtime
uses pinned Arkworks bindings (py-arkworks-bls12381 0.5.0) on Python 3.13,
3.14 and 3.15. Checked point decompression validates subgroup membership;
we additionally reject infinity and noncanonical encodings. Development tests
cross-check hash-to-curve and real beacons using the independent py-ecc
implementation. The wire protocol is unchanged.

## Deterministic derivation

1. Set width = max - min + 1 and limit = 2^256 - (2^256 mod width).
2. Construct seed = ASCII `verifrand:integer:v1` followed by one zero byte,
   the 32 raw commitment bytes, and the 32 raw beacon randomness bytes.
3. Starting with counter = 0, hash seed || uint64_be(counter) using SHA-256.
4. Interpret the digest as an unsigned big-endian integer x.
5. If x >= limit, increment counter and repeat (never switch rounds).
6. Return min + (x mod width).

Rejection sampling removes modulo bias under the uniform hash-output model.
All values are deterministic after the beacon is published. There are no local
random seeds. Different contexts provide domain separation, not a claim of
information-theoretic independence for draws using the same beacon.

## Verification

A proof contains a receipt, beacon, and result. Reconstruct the commitment,
compare the expected request/receipt, verify the pinned BLS signature and digest,
and reproduce the integer. The verifier needs neither the VerifRand server nor
network access when given the proof. Verification of prior publication is a
separate obligation (see threat model).

The historical round 1 test vector is fetched from:
https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/1
