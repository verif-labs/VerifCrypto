# Session protocol v1

Algorithm ID: `ecvrf-p256-sha256-tai-rejection-v1`. This is a separate
mode; the standalone `sha256-rejection-v1` protocol is unchanged.
The session mode prioritizes low latency and allows the service administrator
to know future outcomes after session initialization. See the [VerifRand threat model](https://github.com/verif-labs/VerifRand/blob/main/docs/threat-model.md).

## Commit and anchor

1. The caller chooses a unique ASCII context (1–160 characters from the
   permitted set: starts with an alphanumeric character; subsequent characters
   alphanumeric or `_.:/-`) and a future round on a pinned drand chain (Quicknet or Evmnet).
2. POST `/api/v1/sessions` with `{"context":"game:123","round":35105605}`.
   Optional `chain_hash` defaults to Quicknet. For Evmnet set it to
   `04f1e9062b8a81f848fded9c12306733282b2727ecced50032187751166ec8c3`.
   The same selected chain hash is included in all commitment and draw inputs.
   New requests must be committed within ten seconds before the scheduled
   round. The server creates a fresh P-256 key pair using the OS-backed RNG,
   persists the private scalar, and returns a receipt with its public key
   (33-byte compressed SEC1, lowercase hex). The receipt's ID is hex(SHA256(C)),
   where C is the canonical JSON of exactly these fields:

   ```json
   {
     "algorithm": "ecvrf-p256-sha256-tai-rejection-v1",
     "chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
     "context": "game:123",
     "public_key": "<66 lowercase hex characters>",
     "round": 35105605
   }
   ```

   All canonical JSON in this document is encoded as ASCII, sorted keys
   lexicographically, separators comma and colon without whitespace, no
   trailing newline; integer values are decimal, not strings. Receipt
   timestamps and ledger indices are not hashed into the ID. They are server
   assertions, not third-party timestamp proofs. A verifier should retain
   and compare the entire observed receipt.
3. Before the round's scheduled time, participants independently observe and
   agree on that receipt and refuse replacements. Identical commit requests
   return the original receipt; different rounds or chains with the same context are
   rejected. Afterward, GET `/api/v1/sessions/{id}?wait=true` resolves the
   exact round. The public session anchor is `{"receipt":...,"beacon":...}`.
   Validate Quicknet as in the [standalone protocol](protocol.md). For Evmnet,
   pin the Evmnet public key and genesis from VerifCrypto; the uncompressed
   64-byte BN254 G1 signature signs Keccak-256(uint64 big-endian round)
   using RFC 9380 SVDW / Keccak-256 and the Evmnet DST. Randomness is
   SHA-256 of the signature bytes on either chain.
   Never substitute another chain, round or key on failure. GET may return pending
   or 503 while the round is unavailable.
4. Save the verified anchor. Subsequent requests do not fetch drand: the same
   signed beacon is retained in the database and returned in each draw proof.

## Draw and verify

POST `/api/v1/sessions/{id}/random` with `{"index":1,"min":1,"max":6}`.
Index starts at 1 and must increase by exactly one for every new draw.
All integer inputs are within JavaScript's safe integer range; min <= max.
An identical retry returns the saved proof, and a conflicting range or
skipped index returns 409. Every stored proof and increment of next_index
are committed together in the SQLite transaction.

For a fixed anchor and draw, let alpha be canonical JSON of exactly:

```json
{
  "algorithm": "ecvrf-p256-sha256-tai-rejection-v1",
  "chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
  "index": 1,
  "max": 6,
  "min": 1,
  "randomness": "<64 lowercase hex characters from anchor.beacon.randomness>",
  "round": 35105605,
  "session_id": "<64 lowercase hex characters from anchor.receipt.id>"
}
```

Run ECVRF_prove(SK, alpha), using [RFC 9381 section 5.5](https://www.rfc-editor.org/rfc/rfc9381.html#section-5.5),
suite ECVRF-P256-SHA256-TAI (suite byte 0x01). Let pi be the 81-byte
proof and beta be ECVRF_proof_to_hash(pi), 32 bytes. This uses RFC 6979
nonce generation and RFC 9381 compressed point encodings.
The server returns:

```json
{
  "anchor": {"receipt": {}, "beacon": {}},
  "request": {"index": 1, "min": 1, "max": 6},
  "vrf_output": "<64 lowercase hex characters>",
  "vrf_proof": "<162 lowercase hex characters>",
  "result": 4
}
```

The example result is illustrative, not a test vector.
First verify the receipt against your previously agreed receipt, recompute
its ID, verify the pinned drand beacon signature and randomness for the
committed round, and check the draw's index and bounds against your
independently expected request. Compute
ECVRF_verify(PK, alpha, pi) and require success and equality of its output
with the supplied beta. Then, using raw bytes (not textual hex):

```text
seed = ASCII("verifrand:session-integer:v1") || 0x00 || SHA256(alpha) || beta
width = max - min + 1
limit = 2^256 - (2^256 mod width)
for counter in [0, 2^64):
    x = unsigned_big_endian(SHA256(seed || uint64_big_endian(counter)))
    if x < limit:
        return min + (x mod width)
```

Require equality with the returned result. This rejection procedure avoids
modulo bias under the hash-output model. It does not justify choosing an
input or gaming the session after observing outcomes. Proofs contain the
public key and beacon but never the private key.

## HTTP example

The reference CLI is recommended because it checks the observed commitment
time, verifies both signatures/proofs and never advances the requested index
after a failed response. The following Bash/jq example illustrates HTTP
transport only, not full cryptographic verification. Use synchronized clocks
and an existing exported VERIFRAND_API_KEY.

```bash
set -euo pipefail
URL=http://localhost:8000
GENESIS=1692803367000
PERIOD=3000
MARGIN=500
NOW=$(date +%s%3N)
ROUND=$(( (NOW + MARGIN - GENESIS) / PERIOD + 2 ))
CONTEXT="game:$(date +%s%N)"
RECEIPT=$(curl -fsS -X POST "$URL/api/v1/sessions" \
  -H "Authorization: Bearer $VERIFRAND_API_KEY" \
  -H 'Content-Type: application/json' \
  -d "$(jq -nc --arg context "$CONTEXT" --argjson round "$ROUND" \
    '{context:$context,round:$round}')")
OBSERVED=$(date +%s%3N)
ID=$(jq -er .id <<< "$RECEIPT")
SCHEDULED=$(jq -er .scheduled_at_ms <<< "$RECEIPT")
printf '%s\n' "$RECEIPT" > receipt.json
if (( OBSERVED >= SCHEDULED )); then
  echo "Late receipt; retain session $ID; do not replace" >&2
  exit 1
fi
STATUS=$(curl -fsS --retry 5 --retry-delay 1 --max-time 20 \
  "$URL/api/v1/sessions/$ID?wait=true")
jq -e 'select(.status=="ready") | .anchor' <<< "$STATUS" > session.json
for INDEX in 1 2 3; do
  curl -fsS -X POST "$URL/api/v1/sessions/$ID/random" \
    -H "Authorization: Bearer $VERIFRAND_API_KEY" \
    -H 'Content-Type: application/json' \
    -d "{\"index\":$INDEX,\"min\":1,\"max\":6}" > "roll-$INDEX.json"
  verifrand session-verify "roll-$INDEX.json" --session session.json --receipt receipt.json
  jq -e --argjson i "$INDEX" '.request.index == $i and .request.min == 1 and .request.max == 6' \
    "roll-$INDEX.json" > /dev/null
  jq '.result' "roll-$INDEX.json"
done
```

If session resolution fails, retain receipt.json and resolve its original ID
again. If a draw fails, retry only that index and bounds; do not rerun this
whole example for the same game. Public `GET /api/v1/sessions/{id}/random/{index}`
retrieves any completed draw without access credentials. Public history is
paginated by `after` (exclusive) and `limit` (1–100).

## Limits

The expected session must be obtained independently, not merely copied from
an arbitrary proof. The public key's commitment time is not cryptographically
timestamped by the service. Draws can be predicted by the holder of the
private key once the beacon is public; this mode cannot establish that the
game consumed every draw. Application logic must enforce the rules and
sequence. The current service ledger is not immutable against its operator.
The software is a prototype, not an independently audited implementation.
