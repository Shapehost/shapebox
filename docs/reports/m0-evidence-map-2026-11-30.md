# M0-04, M0-05, M0-07 and M0-08 evidence map — 30 November 2026

Tracker rows: [M0-04, M0-05, M0-07 and M0-08](../implementation-tracker.md#m0--prove-the-risky-primitives).
This map is a separate page so that it moves no tracker line: the findings
register and the designs cite tracker lines by number.

The [M0/M2/M4 exit-gate audit](m0-m2-m4-exit-gate-audit-2026-11-30.md)
found that these four tasks had no remaining list. Their last notes date from
6 November, and much of their scope was later covered by M2, M3 and M5 evidence.
The tables below map each acceptance clause to that evidence. Docs only: nothing
was run, no status or percentage changes, and no register row is credited. The
nested-lab limits of the cited reports still apply (one shared parent, see the
[baseline report](m0-baseline-and-compatibility-2026-11-17.md)). A
remainder is dated 30 November, and the window named in it is where the lab
evidence plan already places the work. **No task closes:** each one keeps a
clause without a receipt.

**M0-04: jailed Linux boot**

| Clause | Evidence | State |
|---|---|---|
| Boot through the jailer | [First jailed boot](m0-first-jailed-boot-2026-11-06.md); product path: [persistent runtime](m2-persistent-linux-runtime-2026-11-07.md), [qualified Ubuntu base](m2-qualified-linux-base-2026-11-13.md) | Covered |
| UID/GID separation | UID/GID 61000 ([first jailed boot](m0-first-jailed-boot-2026-11-06.md)); per-guest UIDs 200000 and 200001 on the product path ([concurrent runtime](m2-concurrent-networked-runtime-2026-11-11.md)) | Covered |
| Protected socket | Chroot inode identity and a separate network namespace (first jailed boot); the API and vsock sockets are opened through anchored descriptors and pidfd ownership ([persistent runtime](m2-persistent-linux-runtime-2026-11-07.md)). No receipt records the socket's owner and mode, or a refused access from another UID | **Open** |
| Seccomp | Mode 2 on every VMM thread (first jailed boot; repeated in the [restricted network](m0-restricted-network-2026-11-06.md) receipt) | Covered |
| cgroups | Membership plus memory, CPU and pids limits (first jailed boot); per-runtime cgroup limits on the product path (persistent runtime) | Covered |
| Guest-agent/vsock handshake | Readiness and bounded exec over vsock ([guest protocol](m0-guest-protocol-2026-11-06.md)) | Covered |
| Block I/O | Synced marker on a separate data disk (first jailed boot); root and data markers across cold restart ([cold restart](m2-cold-restart-2026-11-11.md)) | Covered |
| DNS and egress | Public DNS/HTTP with counter-backed denial of private, metadata and gateway targets ([restricted network](m0-restricted-network-2026-11-06.md)); two guests with inter-VM denial and MAC-spoof drops ([concurrent runtime](m2-concurrent-networked-runtime-2026-11-11.md)). **IPv4 only**: the IPv6-denial probes that the restricted-network report names as next were never run | **Open (IPv6)** |
| Cleanup | Exact resource cleanup in every cited receipt; machine deletion ([deletion](m2-machine-deletion-2026-11-11.md)) | Covered |

Remainder (30 Nov):

1. IPv6 egress denial, and the spoofing and established-flow cases, in LW6
   ([LW6 runbook](../runbooks/lw6-hostile-guest-network.md), NOT DRILLED;
   [SEC-02](../security/findings-register.md#sec-02) part,
   [LNX-03](../security/findings-register.md#lnx-03) single-host part).
2. A receipt of the Firecracker API socket's owner and mode inside the jail,
   with a refused connection from another runtime UID. This can be added to the
   LW6 or LW7 window on release N. No tool exists yet.

**M0-05: storage on XFS reflink**

| Clause | Evidence | State |
|---|---|---|
| Raw root/data images on XFS reflink | [Lab provisioned](m0-lab-provisioned-2026-11-06.md) (reflink check); product-path runtimes run from pinned raw images on the XFS data mount (persistent runtime, qualified Ubuntu base) | Covered |
| Clone and full-copy behaviour | Reflink 2.345 ms and full copy 6.550 ms on a 32 MiB image; clone allocation 65,536 → 4,624,384 B after a write ([storage and clock](m0-storage-clock-2026-11-06.md)) | Covered (one small image) |
| Independent writable clones | A clone-only write changed the clone and left the seed intact (storage and clock); peer root/data isolation with two Ubuntu guests (qualified Ubuntu base) | Covered |
| Coordinated disk generations | Both writable disks captured with RAM at one generation, and every artifact hash verified at restore ([managed checkpoint](m5-managed-checkpoint-2026-11-14.md)); generation markers across cold boots 2 and 3 ([cold restart](m2-cold-restart-2026-11-11.md)); transfer-journal fault matrices ([report](hostruntime-transfer-journal-faults-2026-11-19.md), source) | Covered |
| Growth and headroom | One clone write (above) and +4,231,168 B of data-filesystem use across the primitive 100-cycle run; per-runtime headroom checks on the product path (persistent runtime, qualified Ubuntu base). The [baseline report](m0-baseline-and-compatibility-2026-11-17.md#disk-growth-and-headroom) states that none of these is a growth bound | **Partial** |
| Reclamation | Free space had not rebounded at the post-cleanup sample; "reclamation timing was not established" (baseline report) | **Open** |

Remainder (30 Nov):

1. Disk growth under sustained writes, recorded per cycle in the LW8 disk half
   ([release-N 100-cycle](../runbooks/release-n-linux-100-cycle.md), NOT DRILLED).
2. Post-cleanup reclamation timing, sampled until free space settles, in LW7.
3. The same measurements on dedicated hardware in LW18
   ([LW18 two-host runbook](../runbooks/lw18-two-host-lab.md#7-the-p0-12-record-and-the-m0-matrix)
   §7, merged in [PR #856](https://github.com/ccycv/agents-cloud/pull/856);
   NOT DRILLED).

**M0-07: full checkpoint and same-host restore**

| Clause | Evidence | State |
|---|---|---|
| Full RAM/device state plus all writable disks | Idle checkpoint ([idle checkpoint](m0-idle-checkpoint-2026-11-06.md)); managed installed suspend/resume twice with RAM continuation: same PID and start ticks, counter advanced, root and data markers kept ([managed checkpoint](m5-managed-checkpoint-2026-11-14.md)) | Covered |
| I/O draining for the pinned release | Idle workload only (idle checkpoint). The continuous-writer runs stalled at cycle 30 and failed after 77/100 verified cycles ([checkpoint I/O reliability](m5-checkpoint-io-reliability-2026-11-15.md); CKP-30); an earlier 100-cycle disk run ended in a cleanup failure after 100 good cycles (CKP-31) | **Open (active I/O)** |
| Atomic local commit | Ownership store and journal ([checkpoint ownership](m5-checkpoint-ownership-2026-11-14.md)); 24 SIGKILL cases at every durable boundary (PR #331); fsync-error and simulated power-loss harness, with a replay-durability defect fixed ([fsync and power loss](checkpoint-fsync-powerloss-injection-2026-11-18.md)). Source level only | Covered in source; **installed power loss open** |
| Original runtime exit | The source pidfd exit comes before the successor launches (managed checkpoint); the cgroup is empty before restore (idle checkpoint) | Covered |
| Matching-generation same-host restore | Idle checkpoint; two RAM-preserving cycles after a node kill ([resume ACK recovery](m5-checkpoint-resume-ack-recovery-2026-11-15.md)); an incompatible restore refused before launch ([pre-launch refusal](m5-prelaunch-refusal-2026-11-15.md), synthetic compatibility change) | Covered |

Remainder (30 Nov):

1. I/O draining under active writes:
   [CKP-33](../security/findings-register.md#ckp-33) (LW5) and a passing
   product-path 100-cycle run ([CKP-04](../security/findings-register.md#ckp-04),
   CKP-30, CKP-31; LW8 disk half).
2. Real power loss at the commit boundaries:
   [CKP-03](../security/findings-register.md#ckp-03) (LW13, needs H-PWR).

**M0-08: recovery after restore**

| Clause | Evidence | State |
|---|---|---|
| vsock reset | Fresh vsock connections after restore (idle checkpoint); guest-agent loss and restart with no adoption of the old session ([guest crash](m3-terminal-guest-crash-2026-11-13.md)) | Covered |
| Guest clock correction | Cold boot −3600.798 s → −0.822 s, and after restore −3601.346 s → −0.381 s ([storage and clock](m0-storage-clock-2026-11-06.md)); explicit clock sync required before Running on the managed path (managed checkpoint) | Covered |
| Host-agent reconnect | Node-agent kill and automatic restart during resume completion ([resume ACK recovery](m5-checkpoint-resume-ack-recovery-2026-11-15.md)); node-agent restart preserved the peer ([concurrent runtime](m2-concurrent-networked-runtime-2026-11-11.md)) | Covered |
| Session recovery | Terminal sessions recovered through gateway, node-relay and guest-agent crashes ([gateway](m3-terminal-gateway-crash-2026-11-13.md), [node](m3-terminal-node-crash-2026-11-13.md), [guest](m3-terminal-guest-crash-2026-11-13.md)) | Covered for Linux terminals |
| Immutable memory backing-file retention | Consumed private backing is collected only through a typed receipt that binds the consumer's exit ([checkpoint I/O reliability](m5-checkpoint-io-reliability-2026-11-15.md), source tests; the installed diagnostic failed at teardown); a premature `memory.bin` unlink on replay was found and fixed (fsync and power loss, source). The [M5 exit-gate audit](m5-exit-gate-audit-2026-11-30.md), invariant I3, leaves installed power loss during collection and retention over 100 cycles open | **Partial** |

Remainder (30 Nov):

1. Memory backing-file retention over a passing 100-cycle run
   ([CKP-30](../security/findings-register.md#ckp-30); LW8 disk half).
2. The same under installed power loss during collection (LW13).
3. Android clock and session behaviour belongs to M0-10, not here.
