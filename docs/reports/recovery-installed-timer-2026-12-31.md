# Installed backup timers and recovery on 31 December 2026

Two systemd timer activations produced separate encrypted backups in
an isolated Ubuntu 24.04 guest. A second PostgreSQL cluster in that
guest restored point B. Both the source and the target ran PostgreSQL
16.16. This covers the installed timer and restore path for metadata
on one host. [OPS-03](../security/findings-register.md#ops-03) and
[OPS-19](../security/findings-register.md#ops-19) remain open.

## What triggered each backup

The lab verified the signed test package at
`40f7d005940b4f5af11bda1d2874cc4837237303`, including the shipped
[timer](../../packaging/systemd/shapebox-control-plane-backup.timer)
and [service](../../packaging/systemd/shapebox-control-plane-backup.service).
The guest had four virtual CPUs, 8 GiB of RAM and no network adapter.
It ran the backup service unchanged. For each point, a temporary
timer override cleared the daily schedule and supplied one absolute
UTC date and time. The override used `RandomizedDelaySec=0` and
`AccuracySec=1ms` and retained `Persistent=true`. No operator
started the backup service manually or advanced the guest clock.

| Measurement on 31 December | Point A | Point B |
| --- | ---: | ---: |
| Scheduled time UTC | 10:24:26 | 10:24:44 |
| Delay to the recorded timer trigger | 1.476 ms | 1.473 ms |
| Snapshot time UTC | 10:24:26.058702 | 10:24:44.057137 |
| Service runtime on the monotonic clock | 5.371891 s | 5.090263 s |

The two snapshots share a UTC date. The exercise did not test the
shipped 02:30 UTC daily schedule, randomized delay, catch-up after
downtime or retention across dates. The [December metadata drill](recovery-installed-metadata-2026-12-30.md)
used separate guests and manually started the service.

## Recovery of point B

The source reported migration 118. The target rejected three attempts
to combine mismatched inputs. Scratch verification took 4.723 seconds
and the measured restore took 4.692 seconds. The interval from unsealing
to first readiness was 10.965 seconds. These timings overlap.

The target used fresh authorities. A marker written after point B was
absent, two tickets expired and one session was revoked. An anonymous
session request returned HTTP 401. Audit verification reported
`pass_unanchored_tail`. Two service starts reached readiness. The
service refused each of six separate startup cases with exit status 1.

- A missing receipt, a changed receipt and a tampered receipt.
- An origin that impersonated the source, the original keys and a
  different execution key.

Both services and both clusters stopped. The guest shut down and the
launcher verified removal of its disposable files.

## Remaining recovery work

There were no published workloads or enrolled nodes in this fixture.
The [Linux boot drill](recovery-linux-boot-2026-12-31.md) was a separate
experiment. This run did not measure independent retrieval, key recovery,
managed PostgreSQL restore, replacement infrastructure, workload startup
or end-to-end recovery. The [recovery objectives](../plans/completion/recovery-objectives.md)
still require owner decisions.

## Comparison digests

| Object | SHA-256 |
| --- | --- |
| Test release archive | `2f3315752d84d005fd0fbfa8379aa5a0685f9d5fcae0a5eac533c760813aee6a` |
| Shipped timer | `31beb321e703d654fca47293dde2fc0078ac88d33a6ea90d080d027880fc5714` |
| Shipped service | `4e3d601a6ac032833724a9e946f05225356e2e50b64b5a2a171f43ebff9e849b` |
| Backup manifest A | `39f20645227117f5ed073a8a08e2df909ef96e6a5d84ee35714969dc19364de7` |
| Backup manifest B | `dfd9785502bbf2a9d572a9c16a9a81d85dacd8c99be193fe2e170b6f158ebdbe` |
| Restore receipt | `d9a7c5c7d4758626df7abd07bb8909e6363cd2c52efaf62db0ca71b6aa402eab` |
| Redacted result | `12de0ac424eff31d6bfe81abf071b8fb9ff1b1903879e7f0cd5b4fb19d3dadc0` |
