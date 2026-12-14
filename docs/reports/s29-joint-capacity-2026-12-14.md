# Combined checkpoint guest storage estimate, 14 December 2026

**The default writer alone exceeds a 1 GiB data disk by 4,980,736 bytes.**
This is an offline comparison for [L08N](../plans/completion/delegation.md#l08n).
The revised network fixture and evidence checks have only run locally. No installed workload or approved bundle changed.

## File growth

The [disk fixture](../../scripts/lab/checkpoint_io_reliability_fixture.py)
appends an eight-digit sequence, colon, eight-digit complement, colon,
4,096 digits and newline. Each record occupies 4,115 bytes on **each**
disk. The writer stops with an error at 262,144 records, or 1,078,722,560
bytes per file. One append can be in flight beyond the last acknowledged
pair. The [network fixture](../../scripts/lab/checkpoint_network_fixture.py)
starts before this writer. Its initial free-space reading precedes uploads.
It budgets a 128 MiB ledger plus 32 MiB reserve on each filesystem.

The [calculator](../../scripts/lab/checkpoint_joint_capacity.py) at
`50c087448` uses pre-upload available bytes for the guest filesystems
containing the root log and data log. Enter each allocation unit separately.
Data also carries the client and a credential of at most 65 bytes. Round
each file up to a whole block, including the two separate uploads. After
reserving these files and the ledger and reserve, round remaining bytes down
to a whole block. Divide by 4,115, round down and take the smaller result,
capped at the writer limit. A zero ceiling means no record fits. A zero
acknowledgment allowance means no positive acknowledgment leaves room for
the next record.

## Reproduction

The following example deliberately uses the full nominal disk sizes as
optimistic upper bounds, 4 KiB blocks and an illustrative 8 MiB client.

```sh
python3 -I -B scripts/lab/checkpoint_joint_capacity.py \
  --root-bytes 2147483648 --data-bytes 1073741824 \
  --root-block 4096 --data-block 4096 --client-bytes 8388608
```

| Filesystem | Required bytes at writer limit | Margin in bytes | Record ceiling |
| --- | ---: | ---: | ---: |
| Root | 1,246,494,720 | 900,988,928 | 262,144 |
| Data | 1,254,887,424 | −181,145,600 | 218,123 |

The example exits 1 because the full writer cannot fit. At most 218,122
acknowledgments leave room for one more append under these assumptions.
Exit 0 means the model fits the full writer. Invalid inputs exit 2.
The [five tests](../../scripts/lab/test_checkpoint_joint_capacity.py)
passed on Python 3.9.6 and 3.12.13, including the actual two-record shell
writer with sync stubbed, one-byte shortfalls, mixed allocation units,
either filesystem limiting growth and malformed inputs.

## Limits

Real available space excludes existing files, filesystem metadata and
reserved blocks. Additional metadata growth, transient upload staging,
other writers, quotas, inodes and RAM-backed files need independent checks.
Guest free bytes do not establish host XFS or parent capacity. The estimate
cannot predict how many records a run will produce. A calculated ceiling cannot guarantee enough time for all requested cycles. Keep the
[separate scheduling and witness conditions](release-n-capacity-2026-12-13.md#what-can-be-staged-before-l01)
in force.

## Network writer and cleanup

At `86949a160` the [network strategy](../../scripts/lab/checkpoint_network_fixture.py)
measures available blocks and allocation units on the two log filesystems
before upload and again after network startup. The workspace may be absent
before the first upload. It must then resolve to a directory on the data
device. Both samples budget the uploads, even if they already occupy space.
The client is limited to 64 MiB by the [CLI](../../cmd/shapebox/user_file_stream_io.go).
Each sample must leave room for one initial acknowledgment, two advancing
observations per cycle and one further record. Six or 202 records are
necessary for two or 100 cycles respectively. These lower bounds do not
predict actual write volume.

The [writer](../../scripts/lab/checkpoint_io_reliability_fixture.py)
at `935e6445b` compares device IDs again and passes the lower ceiling to
its transient unit. Each observation checks the running process, cap
and script digest. The record complement still uses 262,144. A local
Noble container ran the shell writer and rejected a missing or changed
limit and a changed script. Disk-only launch text and probes stayed
unchanged. No installed systemd launch was tested.

At `cc26e4c55` the [shared reader](../../scripts/lab/checkpoint_network_cycle_count.py)
recomputes the ceiling and checks the disk progress copies, devices,
process identity and both acknowledged prefixes across every cycle.
At `1f30f209d` the [cleanup check](../../scripts/lab/service_split_smoke.py)
also requires these records before clearing forwarding journals.
Previously all six malformed fixtures reached cleanup. Missing capacity,
altered final acknowledgment and a mismatched cycle count now each stop
both run sizes. All 93 focused tests passed on network-disabled Linux
ARM64 including the four root-only launcher tests. Rebuild and review
the entire source manifest before use. The earlier disk run and witness
permissions do not authorize a network run.

The [composed replay](s29-joint-flow-2026-12-14.md) then exercised both
strategies with synthetic responses. A clean archive at `4db50dc76`
passed 100 tests on Linux ARM64 including that replay and the corrected
non-network installation fixture. The test image used no network or
additional capabilities. This does not qualify a real guest or witness.
