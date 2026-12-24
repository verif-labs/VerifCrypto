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

## Install

Once the first version has been published on PyPI:

```bash
python -m pip install verifcrypto==0.1.0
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
3.11–3.13 and builds the distributions without publishing from PRs.

## Release to PyPI

Use [PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/).
Before the first release, configure a pending GitHub publisher on PyPI:

| Field | Value |
| --- | --- |
| PyPI project name | verifcrypto |
| Owner | verif-labs |
| Repository | VerifCrypto |
| Workflow name | publish.yml |
| Environment | pypi |

Create the `pypi` environment on GitHub (optionally configure approval and
branch/tag protection). Once merged to main, create a GitHub Release
`v0.1.0` or manually run **Publish to PyPI** on main. The release tag must
match the version in pyproject.toml and identify a commit on main. This
workflow reruns tests and distribution checks and grants OIDC permission
only to its isolated publish job. No PyPI API token is needed. A version
cannot be replaced; increment the project version for subsequent releases.

VerifRand and VerifDices install the specific published version directly
through pip. Do not rerun their new builds until the project/version is
published by the trusted workflow.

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
