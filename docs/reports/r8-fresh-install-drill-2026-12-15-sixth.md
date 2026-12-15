# Paris fresh installation on 15 December 2026 UTC, sixth run

**The installed R8 sequence passed through step 11.** One machine reached
Running, remained running through a fresh qualification, stopped and was
deleted. The node recovered automatically after reboot. Teardown, reinstall
and revocation passed. All four sweeps had zero residual lines. The separate
native AMD64 Compose check passed on the same candidate. No release gate changes.

## Candidate and environment

The [R8 procedure](../runbooks/r8-fresh-install-drill.md) used the
[#1162 merge](https://github.com/Shapehost/shapebox/pull/1162)
`9545c092636a53499151e3402d8b0bd927f2363e`, tree
`30ff546ef74f8543de31425d6e890fe14c44d99e`, including #1034, #1037,
#1038, #1040 and #1044. Go 1.27.3 built the disposable Linux AMD64
release `v0.0.0-drill.1` with a test signing key. Independent builds
agreed on all five binaries. Before ordering, ten public source comparisons,
four browser licence checks and the three pinned Ubuntu indexes passed.

| Input | SHA-256 |
| --- | --- |
| Manifest | `935b9c78c280bab36c391d49a708a7c5475bf181b784396e93a65f591075fd44` |
| Archive | `a913f2f7433ecc01d9f82732649cb67c1c41605255a424c3d70fb955c3d00a77` |
| Normalized Linux tree with GNU tar 1.35 | `a3b7edcbe9faf440bbd4e0aa8210a88e16be2e2bed15acc421ca175d5b372bac` |
| Ubuntu 24.04 cloud image | `ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2` |

The 17 files comprised `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES`,
`bin/{control-plane,control-plane-recovery,guest-agent,node-agent,shapebox}`,
the five matching `sbom/<binary>.spdx.json` files,
`share/systemd/shapebox-control-plane{.service,-backup.service,-backup.timer}`
and `share/sysusers.d/shapebox-control-plane.conf`.

The EM-B112X-SSD supplied a Xeon E5-2620 v3. Both RAID members were
present. Resynchronization progressed from 7.2% to 62.4%. One nested
Ubuntu 24.04 guest used eight vCPUs, 32 GiB RAM and separate 48 GiB OS
and 320 GiB data devices. Nested VMX, KVM API 12, disposable VM creation,
the signed image checksum, setup reboot, XFS project quota accounting and
enforcement and independent clone writes passed. These observations cannot
qualify independent NVMe hosts or establish representative performance.

## Installed observations

| Step | Result |
| --- | --- |
| 1 | Native AMD64 verification, extraction, all 17 files and normalized tree agreed with the independent reference. The [earlier emulated failure](heartbeat-spacing-2026-12-15.md#candidate-extraction) remains unexplained. |
| 2–3 | Clean baseline and control-plane installation passed on the same boot. |
| 4 | Scheduled backup succeeded. Both status timestamps fell inside the service interval at whole-second precision. The four private records agreed. The hook was local. |
| 5 | BusyBox matched before build and on readback. Root and data hashes matched the plan. Both observers, preflight, service plan, installation and initial qualification passed. |
| 6 | Eleven pre-registration observations included two sequence advances. Create completed. One matching veth, namespace, persistent cgroup and both host lock files passed inspection. A distinct qualification was issued and accepted during the running observation. |
| 7 | The original stop and delete watches completed. The durable terminal recorded `guest_shutdown_observed`. The deletion intent and receipt matched and confirmed disk removal. Runtime objects disappeared. |
| 8 | The first service poll saw the helper activating. All four services became active automatically with zero restarts. Boot and generation changed, the same node advanced one sequence and the saved heartbeat was 68.464 seconds old. Mount identity, serial, inode and filesystem UUID agreed. The network unit completed before helper startup. Forwarding went from 0 to 1 and stayed at 1. The journal recorded a successful smoke on the new boot. Namespace absence before automatic qualification was unobserved. |
| 9 | Both diagnostic formats and two console files passed the name checks. |
| 10 | Cordon and service stops passed. The plan retained one owner with one completed deletion, no accepted loss and no unattributed entries. Check, apply, receipt verification, four archive anchors and unchanged workspace passed. The separate lab decision remained `cp_unverified`. A new identity reached Ready with approved policy and current smoke before the old one was revoked. Final inventory showed Ready and Revoked. |
| 11 | Node and helper stopped. The control plane and backup timer were disabled and inactive. No residual archive names were found. |
| 12 | Skipped during the rental. The automated equivalent passed separately on a fresh native AMD64 host. |

## Native Compose evidence

[Hosted run 49594177999](https://github.com/Shapehost/shapebox/actions/runs/49594177999)
on 15 December used the [automated procedure](../runbooks/r8-fresh-install-drill.md#automated-native-compose-check)
from `42cf0dda2` and a separate checkout of the installed `9545c0926`
candidate. Compose 2.38.2 ran on Linux AMD64 with the CI PostgreSQL
16.16 image. The scratch image matched all three independently compiled
Linux AMD64 binaries before any service started.

| Executable | SHA-256 |
| --- | --- |
| control-plane | `4aa329f3b64a5cce1e55e9951f843bd3ae753d5fa4963a60a34639db3a7a6990` |
| shapebox | `4577d19800cbeb9654a51ea1b8278103c0145a01ca8fe22abbd89a2410260239` |
| dev-compose-init | `495cc4ca5320d6f56f09ad441a45d289a6650a9973568c2818c0fd720d04b59a` |

The runner found no old environment names. Rendered configuration and
service logs each had zero matches. Both services ran with three volumes
and two networks using the expected project names. Both the database
and user were `shapebox`. HTTPS returned 200 using the copied certificate.
Cleanup left no containers, volumes or custom networks. The job closed
stdin separately for each command. The rental transcript below remains
unchanged. The [earlier browser result](s10-amd64-compose-2026-12-14.md)
belongs to a different build.

## Heartbeat evidence

The [fifth run](r8-fresh-install-drill-2026-12-15-fifth.md) missed the
120-second limit. Here the first two control-plane intervals were 73.203439
and 29.006394 seconds. Maximum observed pre-registration age was 71.067
seconds. The first client interval comprised 18.735 ms posting, 57.601541
seconds after acknowledgement, 1.039126 seconds between attempts and
14.546422 seconds before the next post.

While running, 138 observations over 700.954 seconds covered sequences
4–26. Maximum sampled age was 96.856 seconds. The largest consecutive
interval was 101.085460 seconds. Checks covered the original node, boot,
generation, running machine, approved policy and current smoke. The timing
reader recorded 27 preflights (164–195 ms), 27 generation checks
(8.488–17.424 seconds), two smoke calls
(57.405 and 61.190 seconds) and one runtime start (82.389 seconds).
The renewed qualification was accepted
61.275 seconds after issuance with 37.161 seconds left before the prior
receipt expired. The node and helper had zero restarts. These calls can overlap. Do not
add their durations to the heartbeat intervals or attribute the improvement
to parallel disk checks alone. The tests did not inject cancellation,
kill a service or exercise interrupted shutdown recovery.

## Private evidence and cleanup

The independent transcript reader checked the structure of 77 wrapper
commands before guest removal. Detailed commands, outputs, identities
and journal contents remain private. Counts exclude separate evidence
transfer and infrastructure cleanup.

| Step | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Commands | 23 | 2 | 1 | 4 | 5 | 11 | 4 | 15 | 1 | 9 | 2 | 0 |

Step 1 command 2 failed during emulated extraction. Command 3 retained
three matching repeats. Commands 5–12 could not connect during startup.
Command 20 used a wrong local helper path and exited before SSH. The
first native verification ran in command 21. Step 8 command 7 exited 3
while the helper was activating. Commands 8 and 9 confirmed automatic
startup without issuing another reboot.

The independent reviewer accepted the standard four-sweep layout. Each
sweep included devices, run, root, shared memory, locks, cgroup, boot,
EFI, data and root runtime. All seven filtered files per sweep were empty.

| Sweep | Additional mount labels | Unfiltered journal lines | Residual lines |
| --- | --- | --- | --- |
| Baseline | None | 0 | 0 |
| Running | Node credentials and namespaces | 1 | 0 |
| Rebooted | Node credentials and namespaces | 0 | 0 |
| Torn down | Namespaces | 0 | 0 |

Frozen rule 2 matched the running journal line in the backup format
family. The retained sweep includes the count. A subsequent lookup used
an incorrect filename, then an invalid journal boot selector. The exact
subtype was not recovered. A supplemental log digest check also used
three incorrect filenames before hashing the correct workload logs.

The guest shut down and QEMU exited. The disposable directory was removed.
The parent reported 883 GiB free before preparation and after removal.
The watchdog confirmed the server and key absent after 64 minutes 30
seconds. Independent inventory found no servers across six zones and no
project SSH keys. The matching local key pair and temporary build and
transport directories were removed. The shared lab was untouched.
