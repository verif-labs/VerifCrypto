# VerifCrypto

Shared offline cryptographic primitives, proof models and verification for
VerifLabs. Extracted from VerifRand without changing any wire algorithms,
Quicknet trust anchor, commitment bytes, randomness mapping or VRF proofs.

- `verifcrypto.drand`: pinned Quicknet constants, round calculation, native
  BLST BLS verification.
- `verifcrypto.vrf`: RFC 9381 ECVRF-P256-SHA256-TAI key generation, proof
  construction and verification (no network calls).
- `verifcrypto.protocol`: standalone request, receipt, proof, SHA-256
  commitments and unbiased rejection sampling.
- `verifcrypto.session`: session anchor, per-index VRF draw proofs, public
  verification and versioned data models.

There is no HTTP client, server, database or service dependency. The
VerifRand service still owns key custody, relay access and session ledgers;
VerifDices owns dice definitions and calls VerifRand over HTTP. The
cryptographic implementation and Python data model definitions are shared.

## Build and install

```bash
python -m pip install '.[dev]'
ruff check .
ruff format --check .
python -m pytest -q
```

The Python wheel is distributed privately in a GHCR OCI image, not a running
service or a GitHub source checkout. CI builds it with Buildah and publishes
SHA / PR tags and, on main, the project version and latest. Update the version
when releasing changed library code; downstream projects use a specific
version instead of latest. The carrier contains only the wheel under
`/wheels/` (no base operating system).

```bash
podman build -t localhost/verifcrypto:0.1.0 .
```

After the PR is merged and CI publishes
`ghcr.io/verif-labs/verifcrypto:0.1.0`, grant the VerifRand and VerifDices
repositories **Read** access in the package's settings under **Manage Actions
access**. Their workflow-scoped GITHUB_TOKENs can then authenticate to GHCR
with packages: read. No cross-repository source checkout token is needed.
Keep the package private. For local pulls, authenticate to GHCR using an
authorized packages-read credential. Do not copy credentials into images.

## Compatibility and security

[Standalone protocol](docs/protocol.md) and [session protocol](docs/session-protocol.md)
define the existing wire format. Checks use RFC 9381 known-answer vectors,
historical Quicknet signatures, independent py-ecc cross-checks, invalid-proof
tests and deterministic integer derivation vectors.

This is a prototype, not independently security audited. A proof establishes
cryptographic consistency for the committed inputs, not the public observation
time of a receipt or the completeness of a game history. The VerifRand key
holder can predict session outcomes once the beacon is public. Participants
must agree on a receipt before that round and enforce the expected index and
range. No private keys or live credentials are packaged.

Apache-2.0. Part of VerifLabs.
