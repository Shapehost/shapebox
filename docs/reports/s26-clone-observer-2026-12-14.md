# LW13 scratch image observation, 14 December 2026

**The kernel clone passed on lab02 XFS. G-R4 remains open.** The
[observer](../../scripts/lab/checkpoint_clone_observer.py) at `47b436e89`
processed synthetic 32 MiB ext4 images on the guest's XFS data volume.
The retained disk of an installed running fixture still needs verification.

## Lab02 XFS proof

On 14 December from 06:46:00 to 06:46:05 UTC, the harness verified the
guest boot, XFS mount identity, protected directory and free space. It
loaded five SHA-256 checked Python modules from the same commit, including
the [test fixture](../../scripts/lab/test_checkpoint_clone_observer.py).
Each case used a fresh regular image and called `observe` directly.
Linux created the anonymous target and performed `FICLONE` on XFS.
The observer has no copy fallback.

| Synthetic image or input | Observed outcome |
| --- | --- |
| Two complete records | Accepted acknowledgment 2 and 8,230 bytes |
| Same records plus the first 37 bytes of record 3 | Accepted the same 8,230 bytes |
| Journal recovery required, both records readable | Refused with `scratch filesystem check failed` |
| Expected digest set to 64 zeroes | Refused with `writer prefix differs from acknowledged digest` |

Both accepted prefixes had SHA-256
`c03ae6f84b9c6913b1ab3a3681f3babed49b4db30311a604a8061f97d0751e9d`.
The harness compared the complete source image hash before and after each
observation and verified every scratch directory was empty. All four
cases settled and the command exited zero.

The transient unit had private devices and networking, no capabilities,
a strict system filesystem policy and one private writable scratch path.
Limits were 90 seconds, 384 MiB and 24 tasks. Cleanup removed the private
directory. XFS reported 85,782,085,632 bytes free both before and after.
The parent matched its reference except for observation time. Both capacity
checks met the approved window limits while the unrestricted verdict
remained false. The shared gate reopened after settlement.

The local harness and log have these SHA-256 digests.

```text
b1e330026966910a34d0b6416fb1ac3cb4f61b00918b2eeaac3d6983c44b31a4  xfs-proof
84012045faf948be40d17f925676442daae498f5625536aeb8e5826494c2e9c5  xfs-proof.log
```

## Contract

The caller must supply a stopped, independently identified data image,
an already opened read-only descriptor, the reviewed device, inode and size,
and a separate private scratch directory descriptor on the same filesystem.
The caller owns these descriptors and must establish the image belongs to
the intended machine and generation. The writer acknowledgment and SHA-256
must be the last confirmed pair retained independently before the fault.
The observer cannot determine whether a later acknowledgment exists.

The kernel clone target is an anonymous temporary file. The observer
passes only a read-only descriptor for the clone to `e2fsck -fn` and
`debugfs`. It never mounts or repairs the image. The
[prefix reader](../../scripts/lab/checkpoint_clone_prefix.py) compares
every acknowledged record to the deterministic writer format and checks
the digest. A partial record after the acknowledged range is allowed.
The observer drains the remaining output under a byte limit. Each tool
has a 120-second deadline. A changed source, incomplete clone, unexpected
tool output or failed check prevents a positive result.

## Local filesystem limits

The Colima tmpfs supported anonymous targets but refused `FICLONE` with
`EOPNOTSUPP`. Successful local image inspections used a test substitute
for the clone. The Colima Docker writable layer used OverlayFS and refused
the observer's `O_TMPFILE` request before cloning. A separate direct
`FICLONE` probe also returned `EOPNOTSUPP`. The OverlayFS run of twelve
image tests produced nine errors and two failures. Only the lab02 XFS
run above established a successful kernel clone.

## Evidence and limits

A free-block count deliberately changed on a 32 MiB test image exposed
a false acceptance. On e2fsprogs 1.47.0 the checker reported a discrepancy
and declined the fix but returned zero. The observer now requires the
five expected pass lines and the final unlabeled image summary, with
only the standard version banner on stderr. A pending journal recovery
flag also caused refusal. Other tool versions, labels or diagnostics can
require separate review.

On network-disabled Noble ARM64, all twelve
[image tests](../../scripts/lab/test_checkpoint_clone_observer.py) and
six [stream tests](../../scripts/lab/test_checkpoint_clone_prefix.py)
passed. The tests covered missing and damaged data, a partial suffix,
an incorrect digest, link-count damage, source changes, descriptor
checks and scratch cleanup. The maximum accepted synthetic prefix was
262,143 records, or 1,078,718,445 bytes, tested separately as a stream.

Use only disposable test images on a filesystem supporting anonymous
temporary files for this local suite. It does not reproduce the XFS proof.

```sh
cd scripts/lab
python3 -B -m unittest -v test_checkpoint_clone_observer test_checkpoint_clone_prefix
```

The [reboot procedure](../runbooks/release-n-reboot-replay.md) still
requires a reviewed caller, authenticated evidence, independent image
identification, verification of the retained F-RUN disk after the fault,
capacity checks and separate power authorization. No host was rebooted.
