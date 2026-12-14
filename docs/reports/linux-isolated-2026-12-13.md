# Isolated Linux verification after the disk run

The [100-cycle run](release-n-lw8-disk-2026-12-13.md#independent-settlement)
settled before these checks. The [baseline](release-n-profile-sequence-2026-12-13.md#post-l08d-marker-check)
identified 32 retained markers. No installation or archive change was attempted.
Each test group runs separately on lab02 in a private systemd sandbox with
temporary filesystems, isolated networking and a pinned read-only bundle.
Preflight checks bind the VM, boot and XFS mount. The parent capacity check
uses the owner’s time-limited exception. No second VM or external store is
part of these tests.

The controller verifies the archive digest, staged inode and runner inventory.
A passing result requires all named tests and a matching completion receipt.
A package’s synthetic service fixture does not establish that the product
was installed or qualified. The revisions below differ from the disk release.

| Revision | Profile | Result | Archive SHA-256 |
|---|---|---|---|
| `6581e527c` | Root | 45 passed, no skips | `4a33302ec0393cf82ed5377ecf02ffd5296533b61fe93523732fc482bfea9be7` |
| `6581e527c` | Unprivileged | 39 passed, no skips | `e745ff0ecfbe5b74643b79236c40bf94cda88bc89ec7e5d0331fc42e2499071a` |
| `ede87cbc4` | Root | Failed. 64 other tests passed before the runner stopped. | `2f9e6b5ee192157c697dd400647cc16c8c37725c14f87e3d712d7bb5d1c3829c` |
| `ede87cbc4` | Unprivileged | 339 passed, no skips | `934662c3cb07ce81c57b74bc51e4dad528784726693e73ac92c4f376e64f3d76` |
| `be24c225c` | Root | 6 passed, no skips | `dce428c8013c84efeaeae84f7e9caef821f97c791dfa28a517304420887608e0` |
| `98984ed14` | Root | Failed. 69 other tests passed. | `9baf284e1a3209cd53bcb4e0b62e0c3c3cf7a60157afb2d0ee009ed5e2c97d85` |
| `319865b05` | Unprivileged | 82 passed, no skips | `373678c89040aed47023f88087e12186f86ce0ad8d87ae20ae8078cbbd1ae1de` |
| `53fd1eaa0` | Root | 103 passed, no skips | `057c02545e28ec89e81ebe6df27f11f30fd91122efc37a4cf275512ef58d9a3a` |

The [test index](evidence/linux-isolated-2026-12-13.csv) includes only complete
groups. Each top-level pass matched its selection exactly. The coordinator
also matched each launch receipt to the transfer digest and inode.

## Scope

The first root group included six retained marker and assignment cases,
eight publisher cases including protected CA inputs, and 31 upgrade cases.
It used a private writable `/run` for the CA tests. No real service
credentials were read. See the [publisher trust contract](../design/managed-publisher-ca.md)
and [upgrade issuer limits](../design/upgrade-issuer.md).

The unprivileged supplement covered the 39 Linux-only candidates in the
[node client review](nodeclient-linux-coverage-2026-12-13.md). The two
conditional foreign-owner branches require a separate root fixture. A
passing selection grants no coverage for the omitted privileged cases.

## Mixed snapshot failure

The older root archive selected 103 tests. `TestDeletedSnapshotEvidenceMixedSources`
failed and the runner stopped before the remaining groups. The controller
observed a terminal failure, retained its receipt and confirmed the empty-host
baseline again. The original controller recorded the top-level test name only.
The fixture placed a warm source under `/scratch` and the snapshot workspace
under `/root`. These are separate tmpfs mounts. The production verifier
requires the source and its reflink to use the same device.


The fresh run at `98984ed14` preserved both mounts, created the warm
source alongside the snapshot workspace and added an explicit cross-device
refusal test. Both passed. The run then failed in the ordinary and restart
branches of `TestObserveTeardownTerminalsAt` during fixture setup. This
attempt also lacks a completion receipt.

The second fixture requested mode 0555 but the runner's 0077 umask
produced 0500 on the synthetic executables. At `53fd1eaa0` the fixture
sets their exact required mode after creation. The new 103-case run
passed both previous failure points with the same restrictive umask
and separate scratch mounts. Product validation stayed unchanged.

## Node client coverage

The 339-test group included 321 node-client cases, 17 node agent cases and
one CLI case. The six root cases included both [retained chain](../design/retained-teardown-chain.md)
tests, two privileged client tests and two repeated client tests with
foreign-owner branches. Together with the 39 and 82 unprivileged cases,
444 distinct node-client names passed across revisions. The remaining two
of 446 are a subprocess helper and a separate privileged device case.
The desktop operating system’s 319 earlier node-client failures all have
corresponding Linux passes. This comparison does not imply a green macOS
suite or a single release with full Linux coverage.

## Settlement

The six successful groups returned 614 top-level passes, including
overlapping test names and different revisions. Both failed attempts
returned terminal receipts before another dispatch. At 21:15 UTC the
coordinator checked nine temporary inputs by name, device, inode, link
count, ownership and SHA-256 against their transfer records and local
copies before removing them. The 32 historical markers were untouched.
The original input files and failure receipts remain on the coordinator.

The host returned to the empty installation baseline. The parent
inventory matched. The final readings were 124,490,915,840 free bytes and
70,469,369,856 bytes after projected growth under the approved exception.
At 21:16 UTC the coordinator reopened the shared CI gate and checked
its backup. No installation was authorized by these results.
