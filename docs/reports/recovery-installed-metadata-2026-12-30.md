# Installed control-plane metadata recovery on 30 December 2026

Three fresh installations successfully recovered two encrypted snapshots
in the order A, B, A. The repeated restore of A reproduced the first
target's audit head. All three targets created fresh execution
signing keys and node certificate authorities and started the packaged HTTPS service.

[OPS-19](../security/findings-register.md#ops-19) remains open. The
guests ran on one physical host. The test covered synthetic control-plane
metadata with zero guest publications.

## Setup

The source and each target ran Ubuntu 24.04 with PostgreSQL 16.16,
systemd 255 and migrations through version 118. Each VM had its own
boot identity, filesystem, database cluster and loopback TLS endpoint.
The network interface was disabled after package installation. Each
installation verified the bootstrap companion and checked all 18 release
entries against the signed test manifest before use.

- Source revision `40f7d005940b4f5af11bda1d2874cc4837237303`
- Test package `v0.0.0-ci.4` for Linux amd64
- Manifest SHA-256 `2f2b4a293b977e2567cf0e88a5a9ff42bbb584f4f84fae2b99958e16859ebf26`
- Archive SHA-256 `fdc6bda9ea7dde068213c1e3c661a2f4cd5681ffd38e4aee474b2a4c3523210e`

The source used separate migration, runtime and scratch database roles.
It exported a test key bundle, pinned its public identity and created a
single authenticated session. It issued an enrollment ticket before
the first snapshot, a second between the snapshots and a third after
both. Repeating each API request with its original key returned the same
ticket identity without disclosing the token again.

The operator started the packaged [backup service](../../packaging/systemd/shapebox-control-plane-backup.service)
twice. Each invocation used a fresh metadata encryption key and completed
a scratch restore. Both scratch databases were dropped. The source
verified its key bundle against both backups and rejected each crossed
manifest pin. The service and database stopped before transfer. The
source guest remained available to wrap the selected metadata key for
each fresh target. Each target kept its recipient private key locally.

## What came back

| Point | Snapshot in UTC | Tables | Rows | Sealed bytes | Source scratch check (s) |
| --- | --- | ---: | ---: | ---: | ---: |
| A | 21:10:01.343612 | 134 | 133 | 1776382 | 6.198 |
| B | 21:10:09.273368 | 134 | 135 | 1776382 | 4.867 |

| Target | Point | Restored tickets | Expired by fencing | Audit events | Scratch (s) | Restore (s) | Service to ready (s) | Target work to ready (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | A | 1 | 1 | 2 | 5.367 | 4.063 | 0.280 | 11.662 |
| 2 | B | 2 | 2 | 3 | 5.494 | 4.560 | 0.277 | 12.331 |
| 3 | A | 1 | 1 | 2 | 7.076 | 5.247 | 0.275 | 14.342 |

Each recovery transfer carried the selected encrypted backup, its wrapped
metadata key and the public comparison record. The recovery CLI refused
the other manifest digest for decryption, backup verification and
scratch restore. It then verified the selected backup, restored it into a
scratch database, removed that database and performed one fenced restore
into an empty target as a non-superuser database owner.

The restore revoked exactly one session on each restore. SQL checks
found the first ticket for A and both earlier tickets for B. All were
expired. The third ticket was absent in every target. The reader
verified the audit chain with a separate read-only role and checked
the receipt again. Its result was `pass_unanchored_tail`. No external
anchor or MAC verification was available.

The installed restore receipt matched the CLI output byte for byte.
The control plane refused a changed copy before runtime grants. The
operator pinned the genuine receipt and reapplied the split-role grants.
Both HTTPS health and readiness returned 200. An anonymous session
request returned 401. No source credential was replayed. A second
readiness check confirmed the same service PID, zero restarts and the
original receipt digest. All four guests stopped and their temporary
storage was retired after evidence collection.

## Interpreting the timings

Restore time comes from the recovery receipt. Target work starts after
boot, package retrieval, certificate preparation and data transfer. It
includes installation of the release, unsealing, scratch verification,
restore, refusal checks, role grants and audit verification through the
first ready response. The service interval starts immediately before
systemd starts the control plane. These intervals overlap.

The test did not simulate the loss of the physical host. It did not time
failure detection, independent key recovery, retrieval from off-site
storage, replacement provisioning, routing or workload startup. A manual
service start also leaves the backup timer and retention period untested.
The [recovery objectives](../plans/completion/recovery-objectives.md)
still need owner decisions. The [earlier disk recovery checks](recovery-linux-2026-12-29.md)
remain separate from this metadata exercise.
On 31 December a [separate boot drill](recovery-linux-boot-2026-12-31.md)
started one recovered Linux workload twice under Firecracker.
An [installed timer drill](recovery-installed-timer-2026-12-31.md)
on the same date verified two automatic triggers and a metadata restore
to a second PostgreSQL cluster in one guest.

## Comparison digests

| Object | SHA-256 |
| --- | --- |
| Backup manifest A | `d56486b10f610cdef641dc89c9ea441d2546467597892c3b5045c80ac11ad125` |
| Backup manifest B | `d671c9a6075945ed03913a3a6f94770a159e1abcc03df99a9bb8ce1e27e3abd3` |
| Restore receipt 1 | `a2d7cafa346d42483c3fe3273dc31cb13c5e90497a4a664208c52d25c8bfb979` |
| Restore receipt 2 | `101e854fad7d0515ebfa889504dae8583bbb62e849450510fa9652dc00be0bfb` |
| Restore receipt 3 | `f81df39cdd8445e1ebdec901f5d3b120a02d6c838bc61dc2bd38b0ca819830c9` |
