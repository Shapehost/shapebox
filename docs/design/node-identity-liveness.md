# Node identity and liveness observations (S12)

Use the [M1 follow-on runbook](../runbooks/m1-follow-on-release-n.md) for
preconditions, stop rules and evidence handling. This checklist records what
to compare. It grants no live authorization. The runbook and
`scripts/lab/m1_followon` use the `shapebox` CLI. The payloads still check
the lab hostname and store action records under `/run/agents-cloud-lab/m1f/`.
Check names, digests and service plan against the reviewed candidate before
use. Hold a mismatched step for reviewed tooling.

Keep one evidence index for install A. Record release and manifest digest,
control-plane, agent, helper and CLI hashes, plan digest, run ID, host boot
ID, node ID and pool, UTC boundaries and evidence references for each step.
Keep R2 and R5 before LW2. Reserve R4 for the coordinator's irreversible
L14 slot after every other use of this node. Record missing observations
explicitly. A different install cannot fill a gap.

## Source checks

- `TestRotationFencesCompetingHostGenerations` races two overlapping
  certificates on one sequence. The winner changes the generation once.
  Stale heartbeats cannot extend liveness, replace capabilities or change
  readiness. Returning to the original generation requires fresh evidence.
  Acknowledgement retires the old identity and revocation fences the new one.
- `TestConcurrentVerifiedRevocationStopsIdentityTraffic` exercises simultaneous
  mTLS refusals and subsequent local rejection of heartbeat, rotation and
  authenticated transport calls. `TestExitStatusForRevocation` and
  `TestNodeUnitStopsCleanlyOnRevocation` cover exit mapping and rendered policy.
- Linux journal tests cover durable markers, lost heartbeat replies across
  restart and interrupted qualification. Installed rotation, rediscovery,
  marker behavior and systemd restart counts need separate live evidence.

### Helper cgroup replacement on 14 December 2026

[BRW-12](../security/findings-register.md#brw-12) asks whether another
qualification is expected. It is expected when the cgroup identity
changes. [Linux observation](../../internal/hostruntime/cgroup_linux.go)
reads the delegated root's device and inode. [Generation construction](../../internal/hostruntime/generation_linux.go)
includes both in the digest. The [operator procedure](../operator/nodes.md#readiness-after-a-helper-restart)
distinguishes this case from agent-only restart.

With the [new test](../../internal/enrollment/identity_liveness_integration_test.go)
on `39524513a`, changing only the inode moved a Ready node back to
Validating. Replaying the original receipt returned a conflict. The
next heartbeat still showed Validating. The qualification epoch advanced
exactly once. A new accepted receipt restored Ready with the same node ID
and approved policy.

On macOS ARM64, Go 1.27.3 ran the following selection against a disposable
PostgreSQL 16.16 cluster. All 15 top-level runs passed without skips.
The unit rendering test passed for both minimal and M5 profiles.

```sh
go test -race -count=5 -tags integration -run '^Test(HelperCgroupReplacementRequiresFreshQualification|RotationFencesCompetingHostGenerations|ArtifactPolicyReadinessAndDemotion)$' ./internal/enrollment
go test -race -count=1 -run '^TestUpgradeFactHelperRestartEndsMicroVMs$' ./internal/serviceinstall
```

The test supplied synthetic generations and receipts. It did not restart
systemd or measure current installed downtime. Keep the optional drained
restart separate from live-machine continuity in R2.

## R2 · Continuity across restarts

Start Ready with an empty maintenance plan, no retained disks and no live
project machine. Record the successful create and baseline running machine.
For a control-plane restart and then an agent restart, record each boundary
once. Require a new main PID on the restarted side and unchanged invocation
and PID on each unaffected service, including the helper. Check control-plane
health and zero automatic restarts. Match the new agent's heartbeat to its PID.

After each boundary require both a later node heartbeat and a later machine
observation. Compare all runbook identity fields, including runtime start and
node generation, and the persistent VMM PID and process start time. Require
one live machine, running desired and observed state and `runtime_current=true`.
Exclude transient qualification VMMs. A missing VMM or changed incarnation
breaks continuity. Retain the exit classification if available and verify
capacity stays accounted for until cleanup.

Once a machine exists, follow the runbook's typed delete and settlement
path even on failure. Only consider the optional helper restart when drained.
Record generation before and after, whether requalification ran, a fresh
heartbeat, current Linux smoke evidence and restored Ready state.

## R5 · Installed Hosts view

Keep sanitized screenshots with the control-plane hash. Use the dedicated
browser profile and tunnel. Record a separate result for each case.

| Case | Observation |
| --- | --- |
| U1 | Administrator sees matching node, pool, Linux microVM readiness, sequence, unexpired certificate and heartbeat within two minutes of the CLI read. |
| U2 | Two refreshes about a minute apart advance heartbeat and sequence without changing identity. |
| U3 | Capabilities expand as text and are labelled unverified. |
| U4 | Issue a 60-second lab ticket. Check single display and absence from URL and browser storage. Dismiss, reload and cancel by ID, including on failure. Keep the token out of evidence. |
| U5 | Check node and pool in the revoke dialog. Cancel, verify no revoke request and confirm Ready. |
| U6 | Viewer has no host controls. Inventory, ticket issue and revoke APIs deny access with 403. |
| U7 | Capture desktop and 390×844 views without horizontal overflow or visible secrets. |

## R4 · Terminal revocation

Verify settlement, Ready and an empty plan. Start the watcher and confirm
polling before the single authorized send. Require the exact node ID and
positive revoke acknowledgement. On ambiguity record uncertain, continue
read-only checks and never resend.

Capture the exit within 250 ms before systemd collects the unit. Require
`ExecMainCode=1`, `ExecMainStatus=77`, `Result=success`, `ActiveState=inactive`
and `NRestarts=0`. A collected exit is missing evidence. Observe 30 seconds
without restart, a revocation log indication and no failure or start-limit
indications. Verify marker existence, UID 61002, mode 0600 and matching node
ID. Keep only the runbook's allowed marker metadata. Compare two Revoked
inventory reads 120 seconds apart with identical last heartbeat.

Only when authorized and the runbook's start checks pass, observe the single
controlled start. Require a successful start command, the same exit facts
within ten seconds, one revocation and one status-77 indication, no heartbeat,
unchanged marker and another 30 seconds without restart. Preserve the node
for planned teardown. Never re-enroll this identity.

## Isolated Linux verification

On 13 December 2026 the [Linux fixtures](../reports/release-n-linux-fixtures-2026-12-13.md)
at `18c90d1ec` passed five node client and two node CLI cases. They cover
concurrent revocation, stopping across restart, lost replies and generation
changes. Installed renewal and revocation evidence still requires a real
control plane and enrolled node.
