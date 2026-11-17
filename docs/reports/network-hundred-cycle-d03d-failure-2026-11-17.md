# Network hundred-cycle attempt d03d: failed, retained for recovery

The original attempt on witness `d03ddde7a37f4c9e528131d0dde59bf1` failed
after 12 recorded cycles while awaiting resume 13. The controller and guest
harness both exited 1; the controller terminal failure was observed at
09:41:06 UTC on 17 November 2026. This does not establish 100-cycle acceptance.
The [original launch report](network-hundred-cycle-d03d-launch-2026-11-17.md)
remains a historical launch receipt.

The collected guest report is `passed=false`, `cleanup_verified=false` and
`retained_for_recovery=true`. Its error is `Managed resume did not complete`;
cleanup separately reports `Scoped reboot fixture command failed: vmctl`.
Report SHA-256:
`8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a`.

## Observed boundary

The control plane retains pending operation
`b06461c93e1c8b27d5e69da2dc46b7c3` for checkpoint
`2e508772ddd7aca23775e6485bb725ac`, without a resume completion receipt.
That absence does not mean the command was never delivered or launched.
Protected prepared/launched records show the actual launch, followed by guest
network request, acknowledgement and active records. The source ownership
remains `resume_claimed` at revision 2, with no resumed receipt.

The launch record filesystem timestamp is 09:36:17.235125 UTC. Host-network active and
released records have filesystem timestamps 09:36:17.567120 and
09:36:24.252032 UTC: release followed activation by about 6.68 seconds, before
the harness timeout. These retained observations narrow the failure boundary;
they do not identify the original cause. The generic helper rejection and
in-memory console capture do not preserve that cause. No payload-overflow,
guest-crash or successful recovery diagnosis is established.

## Preservation and cleanup limits

Read-only post-failure observation found node/helper units inactive with
`MainPID=0`. The specifically inspected PIDs 17967, 4462 and 4268 were absent;
the matched owned cgroup and namespace observations were empty. This is scoped
evidence, not an exhaustive all-process scan or completed cleanup. Runtime
artifacts, checkpoint memory/state, disks and journals remain retained. The
control-plane summary retains both machine reservations and two checkpoint
disk holds; peer state in that summary remains Running and is not a fresh live
process claim.

A fresh 09:50:03 UTC containment observation (QGA18547) scanned 171 processes
and found no matches for the owned UIDs/runtime executables. The UID/GID61002
service account and all six inspected installation/runtime paths remain present;
`resource_cleanup_proven` is false. This later process observation does not
release retained storage or accounting holds.

The parent comparison matched all four recorded fields: containers, services,
normalized firewall SHA-256 and VM UUID. This is not a comprehensive application
health assessment. No witness reset, cold fallback, new installation or rerun
is credited. Typed recovery/cleanup and independent verification remain required
before reusing the fixed service installation for M3.

Private evidence is retained under
`agents-cloud-network-run-d03ddde7/`: `terminal-report-collection/result.json`,
`failure-runtime-metadata-1/decoded/`, `failure-runtime-state-1/output.txt`,
`failure-timestamps-1/output.txt`, `failure-diagnostics-1/output.txt` and
`parent-after-failure-comparison.json` and `current-containment-1/output.txt`.
The parent comparison SHA-256 is
`ec86e8b958b88b968427ad20c5e6ebf33ea789396a4acca7edaaa2c64e8e4d9d`.
Original records remain unchanged.

## Later read-only peer observation

At 10:05:34 UTC, QGA18625 collected the peer's exact protected history. Operation
`5a393fc9b4f83e409cb76a8d6f4d8746` has a normal `stopped.json` record at
09:41:05.944211678 UTC with `cleanup_verified=true` and no shutdown-evidence
object. Its embedded VM Running observation predates the terminal status.
Neither that embedded field nor the earlier CP Running summary overrides the
stopped receipt. This peer is an unacknowledged normal stop, not an owner-loss
recovery target.

Source review identifies ordinary authorized-stop replay, node stopped-report
and CP stop completion, followed by typed delete as the relevant path. Live
resource and exact-command validation remain required before execution; no
stop reconciliation, deletion or reservation release has been performed by this
read-only observation. Sanitized evidence:
`peer-recovery-metadata-1/sanitized-observation.json`, SHA-256
`7c247ee1f480b23c8f853aeda684e7cd97c7d09fb35657837eb95ddf999876b1`,
under the same private run directory.
