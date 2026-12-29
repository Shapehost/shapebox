# Android qualification on AMD EPYC, 29 December 2026

This two-cycle pilot used the same format 4 release and disks as the
[first attempt](android-qualification-2026-12-29.md). The startup results
apply to a disposable EPYC 8024P host and an 8-vCPU, 40 GiB KVM test node.
The node had a 320 GiB XFS data volume. A separate observer ran on the
physical parent. The control plane and PostgreSQL ran inside the test node.
No external project or production identities were involved.

## Installation

The pilot used the unmodified binaries from
`4328c71c157462e79cd441763a595cd52b09c832`. The timing probe verified the
same 4 GiB root and 8 GiB data disk in 16.741 seconds in sequence and
11.192 seconds in parallel. Each measurement used a full read. These two
observations are sufficient to screen the host for the pilot. They do
not establish capacity or tail latency.

The node had one private dual-stack interface and a separate routing
namespace. The guest used the hosting provider's configured resolvers
after the virtual router's DNS did not respond. The observer verified
the TLS certificate, CLI, driver and probe. Both debugging ports refused
connections at both guest addresses.

The 16,271-byte service plan fit the original installer's limit. An
independent Linux reviewer replayed the plan with both uncompressed disks,
then verified the embedded guest agent with the root disk unmounted. All
six artifacts matched again immediately before apply. The helper signaled
readiness in 16.787 seconds under the unmodified 90-second limit. The
three installed unit files, node agent, profile, boot and initrd matched the
reviewed plan. All three units were active with zero restarts.

## Qualification

The control plane accepted the original challenge at 16:52:17 UTC after
58.725 seconds. The receipt reported `linux_smoke_only`, `success=true`
and `ready=false`. The comparison verified the challenge, generation,
receipt digest, time bounds, profile, storage identity, six artifacts and
resource envelope against the same reviewed plan. It does not grant
runtime acceptance.

| Evidence | SHA-256 |
| --- | --- |
| B.1 build record | `b7782de83443cf2d9b5d7556709b975d55500fd85589a062b1d4456a5af808a4` |
| B.3a manifest for `candidate-HhKzHJPb` | `8443b0d471623ceb1a522dfb26d028d4f6529ceee4d8bfdd4309db475ba668ca` |
| Guest agent read from the root disk | `29821ebf1cf4e04d70fef3aa13985a0bdb587dc677687d7f79e615faea78c343` |
| Installed initrd | `2c4129ff4dda193eec315ff980878603454f724c78e2c5685ca2742c368130ed` |
| Approval | `d6b8e30958895d756503d5baa50de306eea9a0ac150d2420e3583ac8ff4df06d` |
| Service plan review | `10f599c8add8e7d7843e408601eff3877af312bc0f7fb58104541502ee50e322` |
| Disk readback result | `30869fa39d6579246a04e0c0499268302d3b93d40b641b266da93467c20c12c5` |
| Qualification receipt | `5a8796396b8ef4dde5d713e27aaac6efe12c06b8f3020ab89407010909d9736f` |
| Independent comparison | `000a9fd46fe34830a44ad8464e6b1d87ff2f2a123d73199f08741326ac9943eb` |

## Registration

A second review matched the release record, candidate directory, four
candidate file digests and installed initrd to the pin change at
`84884a30050b2d8f5af01e04e7a2bd2d941e3193`. The raw profile digest
was unchanged. The registration tool and its runbook checksum were the
only changed files in that revision. The control plane had one freshly
enrolled node. Only the operator joined the new project. The other test account had no membership.
The policy manifest digest was
`a6172aec584870e6abf3a73d97a532c16256444d966ef9807d568a659ff5d8ce`.
A separate read confirmed capacity and quota for two machines, 4 vCPUs,
12,288 MiB of memory and 147,840 MiB of disk. The
control plane issued one policy receipt. A separate offline replay checked
that receipt and produced the exact template specification. Registration
returned `replayed=false`. The operator discovered the expected isolated
template with no guest NIC and `runtime_acceptance=pending`. An independent
template check confirmed the policy ID, runtime profile and operator
visibility. The driver checked the live qualification again before launch.
