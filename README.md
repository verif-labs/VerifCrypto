# VerifCrypto

Shared offline cryptographic primitives, proof models and verification for
VerifLabs. Extracted from VerifRand without changing any wire algorithms,
Quicknet trust anchor, commitment bytes, randomness mapping or VRF proofs.

- `verifcrypto.drand`: pinned Quicknet and Evmnet constants, deterministic earliest-beacon
  selection, native Arkworks BLS12-381 and py-ecc BN254 verification.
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

## Install

Requires Python 3.13 or newer. CI tests Python **3.13, 3.14 and 3.15**.
VerifCrypto 0.1.3 retains the native Arkworks backend for Quicknet and adds
Evmnet validation with py-ecc BN254 pairings and RFC 9380 SVDW / Keccak-256.
The Quicknet commitment IDs and VRF derivation are unchanged. Session requests
may explicitly select either pinned chain; standalone requests remain Quicknet.
The Evmnet verification path is tested against a public mainnet signature from
[drand-client](https://github.com/drand/drand-client/blob/master/test/beacon-verification.test.ts).
BN254 verification is slower than the native Quicknet path; successful signature
checks are cached by key, round and signature.

Install the published package from PyPI:

```bash
python -m pip install verifcrypto==0.1.3
```

[PyPI project](https://pypi.org/project/verifcrypto/) ·
[Source and issues](https://github.com/verif-labs/VerifCrypto)

For local development:

```bash
python -m pip install '.[dev]' build twine
ruff check .
ruff format --check .
python -m pytest -q
python -m build
python -m twine check dist/*
```

Both the wheel and source distribution are normal Python packages. No
container image, private registry, source checkout or network service is
required to install or use the published package. CI tests on Python
3.13–3.15 and builds the distributions without publishing from PRs.

## Release to PyPI

Use [PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/).
If the publisher is not already configured, configure a GitHub publisher on PyPI:

| Field | Value |
| --- | --- |
| PyPI project name | verifcrypto |
| Owner | verif-labs |
| Repository | VerifCrypto |
| Workflow name | publish.yml |
| Environment | pypi |

Create the `pypi` environment on GitHub (optionally configure approval and
branch/tag protection). Once merged to main, create a GitHub Release
`v0.1.3` or manually run **Publish to PyPI** on main. The release tag must
match the version in pyproject.toml and identify a commit on main. This
workflow reruns tests and distribution checks and grants OIDC permission
only to its isolated publish job. No PyPI API token is needed. A version
cannot be replaced; increment the project version for subsequent releases.

VerifRand, VerifDices, Parchis and VerifAudit install the specific published version directly
through pip. Do not rerun their new builds until the project/version is
published by the trusted workflow.

## Compatibility and security

[Standalone protocol](docs/protocol.md) and [session protocol](docs/session-protocol.md)
define the existing wire format. Checks use RFC 9381 known-answer vectors,
historical Quicknet and Evmnet signatures, independent py-ecc cross-checks, invalid-proof
tests and deterministic integer derivation vectors.

This is a prototype, not independently security audited. A proof establishes
cryptographic consistency for the committed inputs, not the public observation
time of a receipt or the completeness of a game history. The VerifRand key
holder can predict session outcomes once the beacon is public. Participants
must agree on a receipt before that round and enforce the expected index and
range. No private keys or live credentials are packaged.

Apache-2.0. Part of VerifLabs.


### Automatic session allocation

`verifcrypto.allocation` defines the public, versioned group allocation and
receipt verification. The allocation ID binds the group and deterministic
first eligible beacon selection (including the claimed selection time and
margin). Each independent session receipt binds that ID in its context.
Verifiers can check the policy and receipt linkage without trusting a
caller-selected network. Claimed timestamps are not independent timestamps.
