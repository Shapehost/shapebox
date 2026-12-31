# Android qualification pilot on 29 December 2026

**No managed cycle started.** The helper timed out before it reported
readiness. The node never ran. There is no enrollment, current qualification
receipt, observed effective initrd, template registration or workload result
for this attempt. The [AMD replacement](android-qualification-amd-2026-12-29.md)
subsequently passed the startup and smoke checks with the same release.

## Tested inputs

The [29 December coordinator replay](android-builder-2026-12-29.md) supplied
`candidate-HhKzHJPb` and release `4328c71c157462e79cd441763a595cd52b09c832`.
The review requested two cycles with restore enabled. The separate Linux
reviewer confirmed the service inputs, the exact service plan and both CA
pins. Disk readback matched the guest agent and the control plane. The
readback returned `qualified: false`.

| Evidence | SHA-256 |
| --- | --- |
| Build record | `b7782de83443cf2d9b5d7556709b975d55500fd85589a062b1d4456a5af808a4` |
| Candidate manifest | `8443b0d471623ceb1a522dfb26d028d4f6529ceee4d8bfdd4309db475ba668ca` |
| Staged initrd | `2c4129ff4dda193eec315ff980878603454f724c78e2c5685ca2742c368130ed` |
| Service plan file | `9260e403d764d071e220229ea63209dc3eb21f8e74428699ccc848d7f45f6ca4` |
| Service plan digest | `d1d266d355cd98e9da241b84d0036ebf70a14e4b3f523e3611873c278e8a9629` |
| Offline plan review | `fc70c08fb1541ca3e3f0b7900884b21db3a15e284b1cfd962ef489269eea0e7a` |
| Release readback file | `7adde62fe201ffd1f9ca2575d0632704f63a221297b20c55749e3f3c731ce046` |

## Installation

The disposable Xeon E5-2640 v3 parent passed KVM creation and nested VMX
checks. The Ubuntu 24.04 guest used eight vCPUs, 40 GiB of RAM and a 320 GiB
XFS data volume with project quotas. Preflight and an independent reflink
copy and write check passed. The staged 4 GiB root and 8 GiB data disks
matched the reviewed hashes.

The initial management and driver interfaces each added IPv4 observations
to the service plan. The CLI refused the formatted plan at its 16,384-byte
limit before creating a file. The rejected bytes were never saved.

A dedicated router namespace inside the disposable VM then provided
restricted outbound access through one node interface. The direct host-only
IPv4 and IPv6 routes and peer, the four expected port refusals, TLS, DNS,
TCP 443 and the eight-file observer inventory passed again. Only observation
time and available memory changed between preflights. The original CLI
wrote a 16,271-byte plan containing all forwarding observations for this
topology. This run used the released writer throughout. The
[compact encoding](../runbooks/service-install.md) still needs verification on
a new installation with a matching release and plan reviewer.

## Timing and stop condition

Each timing pass checked the same inputs serially first and then in pairs.

| Run | Serial seconds | Paired seconds |
| --- | ---: | ---: |
| Initial | 91.081 | 64.778 |
| First CPU socket | 104.000 | 68.905 |
| Second CPU socket | 99.676 | 63.846 |

All three timing runs verified the source files. The original CPU frequency
settings were restored before installation. The forwarding service started.
The helper used the system's 90-second start limit. Its journal recorded
a timeout 90.237 seconds after startup. The installer left an intent without
a completion record. The automatic restart was stopped. The incomplete installation was left
untouched until teardown.

The [generation deadline](../../internal/localhelper/generation.go) is 45
seconds including queueing. The paired measurements exceed that budget.
This run never reached a heartbeat or a smoke request, so it measured
neither deadline in service. Screen the next host for sustained disk
validation performance before enrollment. Require a fresh accepted receipt
and [independent comparison](../runbooks/android-qualification-review.md)
before registering this candidate.

## Cleanup

The operator compared all three installed unit files with the reviewed plan,
confirmed that no runtime was active and cancelled the unused reservation.
The private control plane and its PostgreSQL instance stopped. The guest,
its disks, bridge and management listeners were removed. Provider inventories
confirmed removal of the server and its temporary SSH key. The lease started
at 14:00:39 UTC and four consecutive empty inventory checks completed by
15:07:04 UTC. A separate all-zone inventory found zero servers and zero
project SSH keys.
