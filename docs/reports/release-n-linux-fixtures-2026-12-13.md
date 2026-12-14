# Isolated Linux regressions on 13 December 2026

Between the [receipt diagnostic](release-n-lw8-disk-2026-12-13.md#receipt-aware-diagnostic)
and the next installed attempt, lab02 ran synthetic tests under transient
systemd units on Linux 6.8.0-155-generic x86_64. The units had private
networking, temporary storage, a read-only system tree, private devices and
no new privileges. No running node or installed control plane participated.
The [test manifest](evidence/release-n-linux-fixtures-2026-12-13.csv) records
the passing top-level Go cases and SHA-256 of each static amd64 test binary.
These are native Linux executions without the race detector.

## Identity, file access and enrollment

At `18c90d1ec`, five node client, two node CLI, four service installation
and one scoped file download case passed under an unprivileged user. The
download test exercised real `openat2` and symlink replacement. An earlier
sandbox masked the syscall and omitted a bootstrap script from the Python
fixture. The rerun removed the interfering systemd restriction and included
the missing fixture dependency. The product code stayed unchanged.

At `adfcc81ee`, Python 3.12.3 ran 14 pending ticket tests and eight mutual
TLS channel tests as root in isolation. All passed with synthetic credentials
and private loopback. Live issuance, trust provisioning, installed consumption,
restart and purge still require separate evidence.

## Capacity and reboot inventory

At `16cc93cd3`, 12 focused cases and a wider selection of 55 passed
as root, with eight cases in common. The first wide run exhausted a 512 MiB
temporary filesystem writing the successor capture in the multi-cycle
deleted-owner fixture. A fresh transient unit used a 3 GiB tmpfs and
4 GiB memory limit with the same test binary. All 55 passed without skips.
These 59 distinct cases include restart inode headroom, retirement replay
and retained network records. Actual reboot, resource pressure and recovery
under the installed services remain open for L07 and L13.
