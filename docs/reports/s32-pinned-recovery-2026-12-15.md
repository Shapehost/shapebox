# Recovery with a separately retained receipt digest

Three [local CLI drills](evidence/s32-pinned-recovery-2026-12-15.json)
at `353b52355` started a fenced control plane after source removal. Each
used fresh disposable PostgreSQL 16 clusters, a non-superuser target role
with database creation rights and a loopback SeaweedFS fixture. As in the
[earlier rehearsal](s32-managed-recovery-2026-12-14.md), a native macOS
ARM64 wrapper ran the [inner script](../../scripts/lab/control_plane_dr_drill_inner.sh).
The wrapper removed the original cluster before recovery and removed
the remaining servers and private files after each run.

The script compared the successful restore command's output with the
installed receipt byte for byte, including the final newline. It used the
output digest in the startup configuration. The source project and one
restorable publication survived. The later marker, active node identities
and unrevoked sessions were absent in all three restored databases.
Each inventory covered 127 tables and 180 rows.

| Run | Dump bytes | Snapshot age (s) | Create DB (s) | Restore and compare (s) | Startup (s) | Declaration to serving (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 907,623 | 2.697 | 0.158 | 0.568 | 0.436 | 1.162 |
| 2 | 907,645 | 2.578 | 0.150 | 0.575 | 0.076 | 0.801 |
| 3 | 907,645 | 2.812 | 0.209 | 0.631 | 0.072 | 0.911 |

All six startup refusals passed in each run. They covered an impersonating
origin, wrong execution key, source keys, an incomplete receipt, a missing
receipt and a receipt with one additional space. The last case parsed to
the same JSON value as the original. The hash comparison rejected it.

The [takeover startup test](../../cmd/control-plane/restore_pin_startup_test.go)
separately intercepted the database dial. The original and replacement
receipts each reached the dial once with their own matching digest.
Replacing only the receipt caused zero dials. No database connection was
made by that test.

At `27ee5370d` a [separate subprocess test](../../cmd/control-plane-recovery/receipt_output_test.go)
checked the post-commit warning and nonzero exit on a closed output pipe.
That change followed the timed runs. A failed output does not undo a
restore. Follow the [interruption procedure](../runbooks/disaster-recovery.md#interrupted-restore).

## Merged code check

The fourth [evidence entry](evidence/s32-pinned-recovery-2026-12-15.json)
covers the [merged revision](https://github.com/Shapehost/shapebox/commit/1fb9357056354a1eae09d4969207e4433a13346d).
It includes the output error fix. The same source-removal drill passed
all six startup refusals, verified the independently recorded digest
against both output files and restored one publication with no active
node identities or sessions. The 907,648-byte dump covered 180 rows and
127 tables. The local interval from declaration to serving was 1.244 s
(0.186 s database creation, 0.618 s restore and 0.440 s startup).
Both clusters and the loopback object store were removed afterward.

## Limits

The [optional pin](../runbooks/disaster-recovery.md#pin-the-restore-receipt)
depends on separately protected configuration. The local fixture holds
both copies on one host. It cannot prove resistance to rollback of both
copies, establish database freshness or certify independent custody.
The timings exclude provisioning another host, detection, re-enrollment
and recovery of a guest. L12 remains open.
