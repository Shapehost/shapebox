# Booting recovered Linux disks on 31 December 2026

A Linux guest booted twice from the output of a scheduled, fenced recovery.
The second boot preserved the restored identity and a queue update from
the first boot. Each boot produced a distinct kernel boot ID and guest
agent epoch. Both shutdowns completed cleanly.

[OPS-19](../security/findings-register.md#ops-19) remains open. This test
extends the [published disk drill](recovery-linux-2026-12-29.md) beyond
the worker handoff. The [installed metadata restores](recovery-installed-metadata-2026-12-30.md)
used separate fixtures.

## Procedure and scope

The lab ran revision `e737498e9bacf8dfa15a7e0dafff4837d37dfd52` in a
disposable Ubuntu 24.04 amd64 KVM guest with PostgreSQL 16.16, a local
object store and dedicated XFS storage. The outer guest had no network
device, host mounts or incoming connections. Two 128 MiB ext4 filesystems
contained a small systemd guest, distinct filesystem identities, a paired
root and data marker, an upload and a pending queue entry.

1. The unprivileged [recovery test](../../internal/machines/recovery_guest_linux_test.go)
   ran with the exact selection `^TestScheduledFencedGuestDisks$`.
   The [scheduled fixture](../../internal/machines/recovery_scheduled_artifacts_integration_test.go)
   exercised a schedule, truncated copy, corrupt chunk, wrong manifest,
   restore admission, worker delivery and takeover. All nine tests and
   subtests passed. The fixture simulated the source runtime, source
   shutdown, qualification and helper. Its handoff included the restored
   disks, publication and snapshot commitments, command digest and kernel
   arguments for the new identity.
2. After the worker and test clusters exited, the
   [cold boot runner](../../scripts/lab/ops19_cold.py) checked the reviewed
   plan, input hashes, bootstrap, agent, kernel, Firecracker 1.16.0 and
   jailer. It started a jailed microVM without a network device, verified
   the guest identity, both file markers and the captured queue, then
   published the queued upload. It verified the shutdown acknowledgement,
   process exit and both offline filesystems.
3. The second launch used copies of the disks left by the first launch.
   It verified the published queue and both markers again. An independent
   reader checked 62 files, including eight disk files, four marker
   observations, three queue observations and two shutdown receipts.
   The original inputs were unchanged. The outer guest shut down and
   its disposable storage was removed.

The initial attempt stopped while preparing the synthetic guest image.
The Ubuntu reboot unit included an install alias. The next attempt verified
the exact unit bytes and omitted that install-only alias from the fixture.
The guest still used the real systemd shutdown path.

## Comparison digests

| Object | SHA-256 |
| --- | --- |
| Backup manifest | `61c2064462dd8a523137c6f3ef4d636298b6626ca7a319437191c637a2020f88` |
| Publication manifest | `d8403060f8eee81bc9bdeba334ee634f4c870f14d2350ee23ab64710af8db934` |
| Snapshot manifest | `68c3cbca5d6da43166f7f1810a4a3231197ced3076637bafd4a0468d869af675` |
| Recovered root | `341085ee92575a2991ad6cc79fb4657a009244868cca6f45dcd32613dd678e50` |
| Recovered data | `4e3a96b6603c980aabb483caad8f53d6b8f9cb646aa8b900f61611c4476db514` |
| Handoff | `cf6ff9830c3eec566f35686e9f9febf477b15cf4b7ae68ad88fdd369565726f7` |
| Cold boot plan | `092a198690e94f1781982bd2dbe26c8b985f7fabc13a49599586503cd1e71d3f` |
| Restored identity observed on both boots | `8a38391078b2686a0f326b31ef78ff54c61f804676304c971e67b8004495cf4b` |
| Cold boot output | `7f6a5ed639c19f796605b08c9a84c9a5024950399688ce33748c7ac943a36ee6` |

## Remaining evidence

The fixture did not run an installed helper or recover an independent
site. It cannot measure time to recover a production workload. The
[installed drill](../runbooks/control-plane-dr-drill.md) still needs
representative data, independently available backups and keys, replacement
infrastructure, fencing of the original site, and a usable workload under
the installed services. Record the separate data ages and recovery
intervals against the [recovery objectives](../plans/completion/recovery-objectives.md).
Managed PostgreSQL and verification at scale remain open.
