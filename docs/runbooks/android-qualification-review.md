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

Have the authorized database reader execute the [single SELECT](../../scripts/lab/android-qualification-review/capture.sql)
against the correct control plane using a read-only session. Use psql with
startup files disabled, unaligned tuples only and stop on error. Supply
the reserved node ID through the private psql variable `node`. Keep
credentials and identifiers out of command arguments and shell history.
Save only the query output in a fresh private 0600 file outside the fixture.
Empty output, multiple rows or a query error invalidate the observation.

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
python3 -IB scripts/lab/test_android_qualification_review.py
go test -race -count=1 ./scripts/lab/android-qualification-review
```

The tests use synthetic observations. They reject a receipt with a
freshly recomputed digest when the wrong UID or the base profile is used.
The cross-language case runs the compiled Go verifier and substitutes
the preceding installer replay.

Before the lane profile comparison was added, a temporary, socket-only
PostgreSQL 16.16 fixture on 15 December 2026
with migrations 0001 through 0008 returned a matching synthetic receipt
before retirement. The same query after retirement failed verification.
The database and binaries were removed. No installed Android run or
managed acceptance is claimed.
