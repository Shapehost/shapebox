# Compare a managed Android qualification receipt offline

Use this check before the [separate Android pin review](release-n-lab02-install-tooling.md#pins-of-the-release-n-android-files-m6-s5).
It compares an accepted Linux smoke receipt with the complete [format 4
Android review](release-n-format4.md#managed-android-service-inputs). It
never changes pins, grants readiness, registers a template or runs an app.

The [reproduced initrd](../reports/android-initrd-2026-12-15.md) is a
candidate value. Confirm that the installed node used it. The reviewed
release, actual staged bytes, trusted approval, node reservation, boot,
XFS volume and service plan must all refer to the same installation.
Recheck the disk candidate, APK, guest agent and registration prerequisites
separately. Never reuse a receipt across boots or installations.

## Obtain one private observation

Only within an authorized disposable installation, collect evidence while
the enrolled node still has a current accepted qualification. A node can
have current Linux smoke evidence before artifact policy approval. The
[control-plane view](../../migrations/0008_qualification_retirement.sql)
also needs that approval for Ready. This comparison checks the former.

Run the [capture tool](../../scripts/lab/android_qualification_capture.py)
on the control plane as the authorized database reader. Use a trusted
absolute path to the PostgreSQL client and an independently confirmed
local socket directory, database, schema and read-only role. The connection
must already support local authentication without a password. Do not change
authentication settings for this tool. Use a trusted copy of the tool and
the adjacent [pinned SELECT](../../scripts/lab/android-qualification-review/capture.sql).

Prepare a private 0600 request file with exactly these JSON fields.
Replace the examples using the approved reservation and CP configuration.
Keep identifiers out of command arguments and shell history.

| Field | Example value |
| --- | --- |
| `socket` | `"/run/postgresql"` |
| `port` | `5432` |
| `database` | `"shapebox"` |
| `user` | `"qualification_reader"` |
| `schema` | `"public"` |
| `node` | `"0123456789abcdef0123456789abcdef"` |

Use absolute paths under private 0700 directories owned by the reader
with no concurrent writers. Choose a new capture path outside the fixture.

```bash
umask 077
python3 -IB scripts/lab/android_qualification_capture.py \
  --psql "$PSQL" --request "$REQUEST" --capture "$CAPTURE"
```

The tool passes the reserved node through stdin, clears inherited libpq
settings, disables psql startup files and runs a read-only transaction.
It requires one current, active row in `lab-android` with the reserved
node as owner, an accepted receipt and a fresh heartbeat by the database
clock. Before writing, it checks that the current qualification ID and
generation match both the challenge and the receipt. The two database
epochs must agree and be positive. These are the same checks performed
during offline review. A mismatch stops capture without writing a file.
The collector saves the exact query output in a new 0600 file and prints only
a JSON object containing `capture_sha256`. On failure retain any partial
file privately and do not use it as evidence. This step cannot independently
establish the identity of the database or verify the receipt contents.

### Timestamp checks for this drill

The collector and offline verifier require all seven database times to be
positive Unix microseconds through the last microsecond of year 9999 UTC.
The [challenge defaults](../../migrations/0006_node_qualification.sql)
give a five-minute lifetime. The [acceptance update](../../internal/enrollment/qualification.go)
sets validity for 15 minutes. Each statement samples `clock_timestamp()`
twice. For this drill, allow at most one second of variation in either
direction between the measured and nominal lifetime. Larger differences
require investigation. This tolerance applies only to evidence review.

Acceptance must follow issuance by less than five minutes and precede the
recorded challenge expiry. Capture must occur at or after acceptance,
less than 15 minutes later, before both matching validity deadlines and
with a heartbeat less than two minutes old. The recorded deadlines can
extend beyond the capture window.

Record the file SHA-256 independently at capture. Retain the approved
window boundaries as UTC Unix microseconds and check the database clock.
Keep the raw file and its transfer record private. The capture contains
host identity and nested runtime evidence. Preserve any refusal for review.
Do not edit timestamps or retry against a different host.

## Replay on the trusted workstation

Use the trusted checkout and Go toolchain from the original service
review. Keep all tools outside the fixture under a private directory with
no other writers. Build the reviewer from reviewed source and retain its
SHA-256 independently. Never execute binaries from the node or capture.

```bash
umask 077
GOTOOLCHAIN=local go build -o "$RECEIPT_VERIFIER" ./scripts/lab/android-qualification-review
chmod 0700 "$RECEIPT_VERIFIER"
shasum -a 256 "$RECEIPT_VERIFIER"
```

Use absolute paths and the independently retained pins, including the
original approval digest and the service review's `review_sha256`.
Keep the same OpenSSL selection as in the original review.

```bash
python3 -IB scripts/lab/android_qualification_review.py \
  --fixture "$FIXTURE" --tools "$TOOLS" --plan-verifier "$PLAN_VERIFIER" \
  --approval-sha256 "$APPROVAL_SHA256" --replay-sha256 "$REVIEW_SHA256" \
  --capture "$CAPTURE" --capture-sha256 "$CAPTURE_SHA256" \
  --receipt-verifier "$RECEIPT_VERIFIER" --receipt-verifier-sha256 "$VERIFIER_SHA256" \
  --start-us "$START_US" --end-us "$END_US"
```

The [wrapper](../../scripts/lab/android_qualification_review.py) checks
the capture and repeats the approved restore-enabled Android service
review. The [Go verifier](../../scripts/lab/android-qualification-review/main.go)
compares both sides of the node, challenge, epoch and generation bindings.
It requires the `lab-android` pool, a fresh heartbeat at capture, a current
unretired qualification, a challenge issued inside the window and a
successful smoke within the challenge and two-minute runtime limits.
It checks the CP's digest over the typed receipt after reconstructing the
original Go field order from PostgreSQL JSONB. It requires the exact Android
shape, host and storage identity and every runtime artifact, including a
nonempty initrd matching the verified fixture.

The wrapper rereads the pinned smoke profile. The verifier derives the
[qualification lane](../../internal/hostruntime/qualification_lane.go)
using the same Go code as the runtime. The workspace ends in
`/qualification` and the lane uses `restricted_ipv4_egress` for smoke
probes. The persistent Android template stays isolated. The receipt must
match the lane profile digest and runtime UID 61001. Go encodes an omitted
`qualification_allow_probe_retry` the same way as an explicit false.
Both forbid retry evidence. A true value permits a validated retry.

Require exit zero and compare the reported initrd, receipt, capture and
review hashes with independent evidence. The result always has
`applicable=false`. A successful comparison establishes internal consistency
at capture only. It cannot authenticate the database, guarantee continued
freshness, prove the running guest's app behavior or replace review of
the host's installed files.

## Local verification

```bash
python3 -IB scripts/lab/test_android_qualification_capture.py
python3 -IB scripts/lab/test_android_qualification_review.py
go test -race -count=1 ./scripts/lab/android-qualification-review
```

The tests use synthetic observations. They reject a receipt with a
freshly recomputed digest when the wrong UID or the base profile is used.
The cross-language case passes a synthetic Go receipt through the Python
collector and compiled Go verifier. It substitutes the database response
and preceding installer replay.

For the [database test](../../scripts/lab/android-qualification-review/capture_integration_test.go),
set `SHAPEBOX_TEST_POSTGRES_BIN` to an absolute directory containing
PostgreSQL 16 server tools and psql. Run as a non-root user with Python 3
available. Verify that the named test runs without a skip.

```bash
go test -tags integration -race -v -count=3 -run TestCaptureThroughPostgres ./scripts/lab/android-qualification-review
```

On 15 December 2026 three runs passed with PostgreSQL 16.16. Each used
a fresh socket-only cluster with the full migration set. A role with
SELECT on the two tables and inventory view captured the synthetic
accepted qualification. The verifier reproduced the receipt digest
after the JSONB round trip and checked the lane profile. The collector
refused both pending and retired qualifications without creating output.
Each cluster was removed.

The integration test also checks that changing the node epoch or generation
makes the inventory stale. It then uses separate synthetic challenges with
a mismatched receipt operation ID or generation and a recomputed digest.
The inventory still reports current smoke in both cases. The collector
must refuse both without writing a file. Installed Android qualification
remains open.
