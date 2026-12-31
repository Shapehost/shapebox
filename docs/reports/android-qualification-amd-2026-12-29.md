# Android qualification on AMD EPYC, 29 December 2026

**Cold readiness stopped at storage.** Installation, Linux smoke and
registration passed. [No managed cycle completed](#managed-pilot).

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

## Managed pilot

**Zero of two cycles completed.** The driver started at 17:00:37 UTC
and finished at 17:22:08 UTC. Its report has SHA-256
`4fb7119fd0d2bae04e9faf846cb0200bb188e94955fdaeaaac9173da6c358825`.
The reviewer checked the failed report against all 19 expected identity
fields, including the release and qualification receipts. The driver
reported one failed assertion (`M6-01.cold_readiness`), ten passes and
seven skipped steps. The machine was created and the runtime acceptance
label stayed `pending`.

| Event | Seconds from driver start |
| --- | ---: |
| Control plane observed the machine running | 86.581 |
| Agent and Android container confirmed | 236.224 |
| First incomplete storage observation | 236.224 |
| Cold readiness deadline exceeded | 1,200.054 |
| Machine stopped | 1,278.563 |
| Machine deletion observed | 1,290.659 |
| Leak check passed | 1,291.284 |

The timeout covered the entire cold start. The last incomplete stage
was `storage`. Android boot, Binder, ADB, display, app continuity,
suspend, resume and fork behavior remain unverified.

## Storage diagnosis

The observer found the expected container image, one private Docker data
bind and the expected root and data disks. Two independent reads yielded
the same anonymized mount inventories. The guest had 21 entries and
the container had 81. The first unrecognized writable projection was
`/system/etc` mounted at `/etc` from the existing overlay. The image
also mounted its flattened APEX modules, ext4 data views and emulated
storage inside the container.

A Linux replay against the original observer stopped at storage after
reading both inventories, before it queried Android boot. This isolates
one reproducible failure. Subsequent stages may have separate issues.

## Teardown and next run

The driver stopped and deleted its one machine, passed the leak check
and logged out both accounts. A fresh operator read matched the original
source and operation, node, template and generation. No checkpoint was
held. The control plane recorded one released reservation and zero active
reservations. All three units stopped, the enrollment was revoked and the
private control plane and database stopped. The disposable VM, disks and
private network were removed. The provider confirmed removal of the
server and temporary key by 17:26:01 UTC. A separate inventory check
confirmed zero servers and keys in the test project.

Keep this candidate on hold. Build a matching release and guest with
the corrected observer, read the guest agent back from the unmounted
root disk, repeat the service plan and qualification reviews, then
review the new pins before a fresh two-cycle pilot. The receipt for
the retired node cannot qualify another machine. The 100-cycle run and
template promotion remain separate decisions.

On 30 December a [fresh isolated guest](android-first-boot-2026-12-30.md)
passed the storage check and reached readiness. The managed two-cycle
pilot still requires its own installation and receipts.
