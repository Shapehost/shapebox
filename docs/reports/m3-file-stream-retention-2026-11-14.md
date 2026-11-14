# M3 natural file-spool retention — 14 November 2026

This pending increment starts from merged PR #95 (`ca55b8a`). Its preceding
[revocation/lost-reply acceptance](m3-file-stream-faults-2026-11-14.md) remains
bounded evidence; natural physical retention expiry was not established by that
run. No retention runtime pass or new source validation is claimed here.

## Required boundary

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
