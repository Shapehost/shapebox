# Release N staging completion checks, 14 December 2026

**The receiver could acknowledge a file after its identity or permissions
changed during the final directory sync.** Before `d5eddc050`, the
[receiver](../../scripts/lab/release_n_stage.py) closed the verified file
before syncing the directory. It now holds a duplicate descriptor while the
temporary name is removed and the directory is synchronized. Before success
it reopens the private directory, matches the final name to that descriptor
and verifies ownership, mode, size and a single link. It also checks for
changes in the file's modification or status-change timestamp across sync.

## Regression evidence

With the new [receiver tests](../../scripts/lab/test_release_n_stage.py)
on the previous code, all five changes below went undetected. The tests
perform the change inside the directory sync callback after the underlying
sync returns.

- The original directory moves and another private directory appears at
  the same path.
- A different inode with the expected content and mode replaces the file.
- The file mode changes from `0600` to `0644`.
- A second hard link appears.
- The file is rewritten with the same byte count and a changed modification
  timestamp.

All five now cause refusal. An injected sync error still fails. Tests
verify that a late failure leaves published files and any replacements
alone. A [loopback test](../../scripts/lab/test_release_n_remote.py)
also reproduced the old success response after the mode change. The new
receiver exits with status 2 and the sender receives no success receipt.

## Verification

A clean archive of `d5eddc050` passed 18 receiver, eight pipe sender and
nine loopback tests on each of macOS ARM64 CPython 3.12.13 and 3.13.13.
The 18 receiver and eight pipe sender tests also passed as UID 0 on Linux
ARM64 CPython 3.12.16 with no external network, no capabilities, a
read-only checkout and a private tmpfs. The loopback tests ran only on
macOS and used disposable credentials.

```sh
python3 -I -B -W error scripts/lab/test_release_n_stage.py
python3 -I -B -W error scripts/lab/test_release_n_send.py
python3 -I -B -W error scripts/lab/test_release_n_remote.py
```

[Exclusive directories](../runbooks/release-n-staging.md) remain required.
The timestamp check cannot guarantee detection of every write, and the
receiver cannot prevent changes after it returns. Keep independent pin
verification at consumption. After a late failure, preserve the stage for
review and retry in a fresh directory. No SSH, QGA, live installation,
ticket handling or purge behavior changed.

## Abrupt receiver death during publication

The [local sender test](../../scripts/lab/test_release_n_send.py) now
interrupts the receiver subprocess with SIGKILL at four precise points
while transferring 2,097,408 synthetic bytes. A test-only wrapper records
the point reached, runs the actual filesystem calls and signals only the
receiver. The sender and receiver code and release pins were unchanged.

| Interruption point | Linux directory | macOS directory |
| --- | --- | --- |
| File sync returned, before readback | Empty | Private temporary name |
| Readback complete, immediately before linking | Empty | Private temporary name |
| Link returned, before temporary cleanup | Final name | Final and temporary names for one inode |
| Directory sync returned, before acknowledgement | Final name | Final name |

Every sender refused the transfer and reaped the receiver with SIGKILL.
The test checked exact names, file type, effective owner, mode 0600,
link count and every byte. When the destination already existed, a
second send to the old directory failed. A fresh directory accepted a
new transfer in every case. The test rechecked the original entries
and confirmed that the new file had a separate inode.

The 18 receiver and nine sender tests passed on macOS ARM64 with
CPython 3.12.14 and 3.13.13, and on Linux ARM64 with CPython 3.12.16
as both UID 0 and UID 65534. The initial Linux fixture omitted the
bootstrap verifier required by the installer review. Both Linux runs
passed after mounting `scripts/release` alongside `scripts/lab`, both
read-only. Containers used a private tmpfs, no capabilities and no
external network.

```sh
python3 -I -B -W error scripts/lab/test_release_n_stage.py
python3 -I -B -W error scripts/lab/test_release_n_send.py
```

These observations cover process death with a surviving kernel. They
do not establish durability after a power loss, remote transport or
installed acceptance. Preserve any interrupted stage and retry in a fresh
directory even when a complete destination is visible.

## LAB-18 receiver modes on 15 December

The [receiver regression](../../scripts/lab/test_release_n_stage.py)
calls the staging function directly with synthetic bytes. Under each of
the three umasks `000`, `022` and `077`, all 14 fixed input names and four
distribution filenames produced single-link regular files owned by the
effective user at mode `0600`. Each attempt to publish different bytes
under the same name was refused. The original inode and bytes remained
in place and the `0700` directory contained only the expected names.

The two commands above passed 19 receiver and nine sender tests on
macOS ARM64 CPython 3.12.13 and Linux ARM64 CPython 3.12.16. Linux ran
as UID 65534 on private tmpfs without networking, capabilities or host
mounts. [LAB-18](../security/findings-register.md#lab-18) remains open.
The installed workflow still needs a replacement for the historical
uploader and effective ownership and mode checks before sealing files
on a disposable target.
