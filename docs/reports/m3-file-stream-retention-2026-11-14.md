# M3 natural file-spool retention — 14 November 2026

Bounded natural guest-spool retention passed run `service-split-e3ce80d9526f`
in 2017.324796 seconds at source `82b796b`, with normal cleanup. All 862 source
entries matched; forwarding returned to 0, no owned network namespaces remained
and the owned observer was removed. Actual before/after parent containers,
services and firewall matched. This extends merged PR #95's bounded fault proof;
broader M3/M4 retention and M0–M7 remain open.

## Acceptance boundary

Prepare an owned guest spool through the real authenticated path. Record its
immutable command expiry and actual retained bytes. Pause only the exact owned
node-agent process so automatic CP cleanup cannot produce a false natural-sweep
pass. Leave the helper, guest agent and both microVMs running. Observe retention
expiry through a narrowly authorized signed observer while the node remains
paused. Prove physical payload removal and terminal state without sending Release
or changing clocks. Then resume the exact process, restore normal control-plane
health and qualification, and complete ordinary guest/resource cleanup.

The shared command lifetime is at most ten minutes and retention is fifteen
minutes after expiry. The guest bridge schedules `Engine.Sweep`; the constant
alone is not physical-expiry proof. Source inspection shows sweep errors are not
propagated as successful cleanup, so the fixture must inspect the actual outcome
rather than infer it from elapsed time. Preserve immutable journal identity and
replay tombstones; retention does not authorize silent transfer-ID reuse.

## Safety and timing review requirements

- Bind SIGSTOP/SIGCONT to the owned node PID, start time, executable and service
  identity using pidfd where available. Do not stop a replacement process.
- Resume in every failure path. An independent bounded watchdog is needed to
  cover abrupt parent termination that bypasses Python `finally`; it must operate
  outside the paused node and avoid helper/guest or unrelated-service mutation.
- Use the isolated non-resource-envelope runtime mode. A policy observer requiring
  an active node process must not be silently bypassed for a retention test.
- The existing 1500-second file-stream deadline cannot contain full ten-minute
  expiry plus fifteen-minute retention and setup/cleanup. Explicitly extend only
  this opt-in mode, including observer/subprocess/watchdog budgets and cleanup
  margin. Use monotonic wait bounds and original command timestamps; no clocks
  or expiration rows may be rewritten to accelerate the test.
- Node heartbeat and qualification may expire during the pause. Receipt-only
  historical observation must not be confused with fresh CP authority. After
  resume, wait for real heartbeat and current qualification before fresh actions;
  do not manufacture Ready state or exempt health checks.
- Establish guest natural cleanup before resuming CP-driven Release. Subsequent
  CP cleanup cannot retrospectively prove the paused-node retention boundary.

## Acceptance ledger

Node owns the narrow signed observer; CP owns the Python fixture; root integrates
and is the sole remote executor. Exact source review, focused tests, protected
observer configuration, candidate/binary/source manifests and before-run parent
state will be recorded when available. Runtime evidence must include actual
expiry/wait duration, before/after spool identity and payload state, unchanged
paused process identity, watchdog disposition, resumed control-plane health,
normal final cleanup and current parent/network comparison. Failed attempts and
maintenance recovery remain separate from a normal passing run.

## Remaining scope

Natural retention of this known owned spool does not qualify arbitrary malformed
journals, disk-full cleanup, host reboot, all crash windows, membership removal,
remote snapshot GC or independent-host durability. Keep those source/test/runtime
boundaries explicit. Private previews, wider M3-02 acceptance and the remaining
M0–M7 milestones remain open.

## Retained Linux preflight failure

The first actual Linux observer race check failed before any retention runtime
started: `TestDroppedChildExecutesPinnedFDThroughPrivateParent` reported
`fork/exec /proc/self/fd/3: permission denied` (package failure in 0.031s).
[Original output](evidence/m3-file-stream-retention/linux-preflight-attempt1-failed.txt)
is retained. The observer owner is correcting execution to a dedicated root-owned
0755 binary at a verified hash path; private configuration/input protections remain
unchanged. Linux revalidation also failed as recorded below; neither failure is a passed test or proof that FD launch is unsupported.

Read-only review of integration commits `515df57` and `bc18f55` found no blocking
mode-wiring issue: strict isolated mode excludes envelope/fault/browser combinations,
a 3600-second deadline applies only to retention, and installed node PID/hash
bindings flow to the fixture. CP clock/watchdog revision `d8357e` uses monotonic
elapsed-time checks alongside guest timestamps, requires a post-expiry retained
observation and paused-node state through physical removal, and resumes through
both `finally` and a pidfd watchdog. This source review is not runtime proof.

### Second preflight and executable-mount diagnosis

[Second Linux preflight](evidence/m3-file-stream-retention/linux-preflight-attempt2-failed.txt)
failed execution of the test's public binary under `/run`. Root inspected the
actual mount and found `/run` mounted `rw,nosuid,nodev,noexec` (with other options).
The first FD test also placed its executable under `/run`; consequently its
permission error does **not** establish that FD-based execution is unsupported.
Both test attempts encountered an unsuitable executable mount. The observer owner
is correcting the test to the intended executable `/opt` mount while preserving
root ownership, exact binary identity and private input constraints. Revalidation
remains pending and no retention runtime attempt has started.

## Corrected validation and runtime attempt 1

Source `82b796b` received exact-head review before delivery. The corrected actual
Linux observer race suite passed in 2.048 seconds, including real UID dropping;
vet and build passed ([third preflight](evidence/m3-file-stream-retention/linux-preflight-attempt3-passed.txt)).
Five Python tests passed in 1.356 seconds
([validation](evidence/m3-file-stream-retention/python-validation.txt)). The two
prior noexec test failures remain retained and are not converted into passes.

Runtime attempt 1 ran from
`/opt/agents-cloud-lab/file-stream-retention-runtime-1d1ca2b95f6f`. Root is the sole
remote executor. The original delivery manifest SHA-256 is
`cb7d6f73aab019db98718ecacbecc1330245f5341f3e46552f843c0d626d5a82`.
The [archived inventory](evidence/m3-file-stream-retention/attempt1-source-manifest.json)
contains 862 entries; its serialized SHA-256 is `7a7ab818e42ebf6be2edf4702a94f33bbc85010744518c8ab0c2154c1c737611`.
The [current parent baseline](evidence/m3-file-stream-retention/parent-before.json)
is archived. The completed natural-expiry and cleanup observations are recorded below.

## Final actual retention outcome

[Final evidence](evidence/m3-file-stream-retention/final-evidence.json) records
`passed:true` and `cleanup_verified:true` for `service-split-e3ce80d9526f`.
The command expired at `2026-11-14T14:13:24.627760Z`; its fifteen-minute retention
boundary was `14:28:24.627760Z`. The same 1 MiB payload (device 65040, inode 53)
was still present at `14:28:09.5328Z`. Guest release completed at
`14:28:26.5139Z`, approximately 1.886 seconds after the retention boundary, and
payload absence was observed at `14:28:28.4448Z` while the exact node remained
paused. No clock or expiry rewrite accelerated this observation.

CP phase was still `releasing` before node resume. After resume, the exact guest
release receipt reconciled and a fresh prepared spool demonstrated staging reuse.
Cold restart compatibility and normal final cleanup passed. The result verifies
this owned physical-spool retention case, not arbitrary corrupt-journal repair or
all retention/GC policies.

The final inventory reverified all 862 entries with normalized digest
`cb7d6f73aab019db98718ecacbecc1330245f5341f3e46552f843c0d626d5a82`.
Forwarding was 0, owned namespaces were absent and the observer was removed.
[Actual parent comparison](evidence/m3-file-stream-retention/parent-comparison.json)
compares current container/service lists and firewall digests from
[before](evidence/m3-file-stream-retention/parent-before.json) and
[after](evidence/m3-file-stream-retention/parent-after.json); all three match.
Historical embedded baseline booleans were not used as interval proof.
