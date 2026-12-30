# Compare a managed Android qualification receipt offline

Use this check before the [separate Android pin review](release-n-lab02-install-tooling.md#pins-of-the-release-n-android-files-m6-s5).
It compares an accepted Linux smoke receipt with the complete [format 4
Android review](release-n-format4.md#managed-android-service-inputs). It
never changes pins, grants readiness, registers a template or runs an app.

For managed format 4 restore, [rebuild the initrd](../reports/android-initrd-2026-12-15.md#before-managed-cycles)
from the selected B.1 release's verified `guest-bootstrap`. The December 15
digest applies only to that earlier build. Confirm that the staged initrd
and the qualifying node's effective initrd both match the freshly derived
SHA-256. An empty pin is invalid for managed restore. The reviewed
release, actual staged bytes, trusted approval, node reservation, boot,
XFS volume and service plan must all refer to the same installation.
Use a fresh approval with the B.3a manifest digest and both original
metadata files. The replay compares the release guest agent and staged
disk digests with that manifest. Keep the independent disk readback,
APK verification and registration checks. Never reuse a receipt across
boots or installations.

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
The collector checks the request bytes and the identity of both private
directories again after the query. It creates a new 0600 file exclusively,
syncs the file and its directory and reads back the exact query output.
Only after those checks does it print a JSON object containing
`capture_sha256`. On failure retain any partial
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
Keep the same verifier profile and OpenSSL selection as in the original
review. For a Linux AMD64 build, add `--linux-go "$LINUX_GO"` to the
wrapper below. Use the same trusted absolute Go path as for B.1.
Build both Go reviewers for this host and independently check their pins.
If the service review used a [compressed Android package](release-n-lab02-install-tooling.md#review-android-disks-without-expanding-them),
set `ANDROID_ARCHIVE` to its absolute path and `RETAINED_DIGEST` to its
independently retained SHA-256. For a loose disk review, leave both unset.

```bash
archive_args=()
if [[ -n ${ANDROID_ARCHIVE-} || -n ${RETAINED_DIGEST-} ]]; then
  archive_args=(--android-archive "${ANDROID_ARCHIVE:?}" --android-archive-sha256 "${RETAINED_DIGEST:?}")
fi
python3 -IB scripts/lab/android_qualification_review.py \
  "${archive_args[@]}" \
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

The wrapper rereads the pinned preflight snapshot. The
[installer](../../internal/installer/preflight.go) records the host
kernel release from `/proc/sys/kernel/osrelease`. The
[runtime](../../internal/hostruntime/generation_linux.go) records the
release followed by a space and the kernel build description. The
verifier requires the entire release to match and a nonempty build
description. The preflight snapshot supplies no independent build
description. This comparison is separate from checking the Android
guest kernel SHA-256. Use a matching wrapper and verifier build.

The wrapper rereads the pinned `services.json`. When the approved service
enables `resource_envelope`, the receipt must include the same resource
policy, fleet capacity including UID and GID bases, and qualification
reserve. The observed host memory total in bytes must match the preflight
snapshot. The [runtime checks](../../internal/hostruntime/resource_envelope.go)
also validate the measured cgroups and executable. When the flag is false
or omitted, the receipt must omit the envelope. That case supplies no
evidence of enforced resource limits.

The wrapper also rereads the pinned smoke profile. The verifier derives the
[qualification lane](../../internal/hostruntime/qualification_lane.go)
using the same Go code as the runtime. The workspace ends in
`/qualification` and the lane uses `restricted_ipv4_egress` for smoke
probes. The persistent Android template stays isolated. The receipt must
match the lane profile digest and runtime UID 61001. Go encodes an omitted
`qualification_allow_probe_retry` the same way as an explicit false.
Both forbid retry evidence. A true value permits a validated retry.

Require exit zero and compare the reported initrd, receipt, capture and
review hashes with independent evidence. Recompute `target_sha256` over
the ASCII lines `android-target-v1`, the verified 32-character node ID
and its 64-character generation digest. Use lowercase hexadecimal and
terminate each line with LF, including the last. Compare with the
independently verified capture. Regenerate and pin older comparisons
from verified inputs before use. The result always has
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
freshly recomputed digest when the host kernel release, runtime UID or
lane profile differs from the reviewed inputs.
The cross-language case passes a synthetic Go receipt through the Python
collector and compiled Go verifier. It substitutes the database response
and preceding installer replay.

### Isolated PostgreSQL evidence at `ba15e263f`

On 15 December 2026 UTC, all three [database test](../../scripts/lab/android-qualification-review/capture_integration_test.go)
runs passed with race detection and no skips on macOS ARM64. The run used
PostgreSQL 16.16, Go 1.27.3 and Python 3.9.6. Each run created and removed
a [temporary cluster](../../internal/pgtestcluster/cluster.go) with TCP
disabled and a private Unix socket. It applied all migrations and ran the
Python collector through psql as a reader with SELECT on `nodes`,
`node_qualifications` and `node_inventory`.

To reproduce from the repository root, use a non-root account with Go
and Python 3 on PATH and Go dependencies already cached. Adjust the
absolute path to the PostgreSQL 16 tools, including psql, if necessary.
Check for three passes of the named test and no skips.

```bash
/opt/homebrew/opt/postgresql@16/bin/postgres --version
env -i HOME="$HOME" PATH="$PATH" GOPROXY=off \
  SHAPEBOX_TEST_POSTGRES_BIN=/opt/homebrew/opt/postgresql@16/bin \
  go test -tags integration -race -v -count=3 -run '^TestCaptureThroughPostgres$' \
  ./scripts/lab/android-qualification-review
```

The collector saved the accepted synthetic qualification and captured
it again after the test restored the original node fields. In both cases
the Go verifier reproduced the receipt digest after the JSONB round trip
and checked the lane profile. The collector wrote no file for any of the
following cases.

- Pending and retired qualifications.
- A changed node epoch or generation. The inventory reported stale smoke.
- Separate challenges with a mismatched receipt operation ID or generation.
  Each receipt had a recomputed digest. The inventory still reported current
  smoke, so the collector had to check the receipt fields itself.

On 22 December, `55a2ee37d` exercised a different nonempty initrd with a
matching synthetic profile, generation, challenge and receipt. PostgreSQL
16.16 reported current smoke and the Python collector saved the capture.
The Go reviewer rejected the same bytes without output when the approved
profile, artifact list or both pinned the original initrd. Matching pins
returned the receipt digest. The capture, review and absent-initrd tests
passed under the race detector without skips.

On 25 December, three repetitions against disposable PostgreSQL 16
servers on schema 108 kept the accepted receipt fixed and changed only the heartbeat.
At 121 seconds old the inventory reported stale smoke. At one hour in
the future the inventory still reported current smoke. The collector
rejected both observations without writing a capture. Resetting the
heartbeat to the database clock restored capture and digest verification.
The restore workflow requires three separate passes without skips.

With [schema 109](../operator/upgrade.md#inventory-freshness-0109), the
inventory itself also rejected the future heartbeat in three local replays.
The collector retains its own timestamp check for older installations.

For release-bound runs use a new private state directory for each run.
The driver uses action and cycle names within that directory. The name
prefix alone does not distinguish runs. Create, restart, snapshot restore
and checkpoint resume each require a new durable request and an explicit
`replayed: false` response. A retained successful response cannot establish
a new scheduler decision. Preserve ambiguous requests and reconcile by
their existing names and keys before proceeding. Never delete an unknown
machine on the strength of a replay. Admission checks current eligibility
for the selected placement. A later qualification on the same generation
can change the receipt, so verify the receipt independently.

**Each installation needs a current receipt.** The
[29 December pilot](../reports/android-qualification-amd-2026-12-29.md#qualification)
compared an installed node's Linux smoke receipt with the approved service
review and staged artifacts before the separate Android pin review. That
comparison covers one boot and generation. The [subsequent cold boot](../reports/android-qualification-amd-2026-12-29.md#managed-pilot)
stopped at storage. Repeat the comparison on every new target.
The synthetic tests grant no readiness and change no pins.

The [separate S03 and S08 issuer requirements](../plans/completion/execution.md#next-dispatch)
also remain open. Live issuance and apply stay disabled pending an
authenticated issuer, an independently published current head, retained
historical proofs and the required custody and recovery checks.
