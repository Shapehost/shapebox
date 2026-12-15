# S05 M1-04 offline staged binary replay, 2026-12-14

The staging receiver accepts direct copies of three release binaries. At
`efd1a501f` the offline installer reviewer accepted a synthetic fixture
with each of those names containing unrelated bytes, tested separately.
It also accepted a leftover `.incoming-` file. The four regression cases
failed against that reviewer on macOS with Python 3.12.13.

The [reviewer](../../scripts/lab/release_n_lab02_install_v4.py) now checks
the size and SHA-256 of every such copy against independent release inputs.

| Fixture name | Verified source |
| --- | --- |
| `node-agent` | Manifest entry for `bin/node-agent` |
| `shapebox` | Build A companion executable |
| `guest-bootstrap` | Release guest bootstrap executable |

Copies must be single-link regular files owned by the reviewer with mode
`0600`. Only a missing entry counts as absent. The review digest now
covers the names and pins of all present copies. With no copies the field
is omitted, preserving previous digests. The receiver-to-review test checks
addition, replay, same-size mutation, removal and restoration. The installer
tests also cover dangling links, lookup errors and refusal before verifier
invocation when a temporary entry remains. Review leaves the stage intact.

## Local checks

Run from the repository root with each interpreter selected as `python3`.

```sh
for suite in lab02_install_v4 stage send ticket_fixture ticket_channel; do
  python3 -IB -W error "scripts/lab/test_release_n_${suite}.py" || exit 1
done
```

All 89 tests (41, 18, 9, 9 and 12 respectively) passed on macOS arm64
with Python 3.12.13 and 3.13.13 and in an offline Linux arm64 container
with Python 3.12.16 as UID 65534. These checks cover the listed versions
and synthetic inputs only.

On macOS with Python 3.12.13, all three top-level recovery tests passed
with `go test -count=1 -race -v ./scripts/lab/release-plan-review`,
including `TestRecoveryPythonVerifier`.

## Limits

The [receiver interruption tests](s06-staging-sync-2026-12-14.md#abrupt-receiver-death-during-publication)
show why absence of a temporary name cannot establish successful transfer.
Linux can discard an unpublished temporary inode. On either platform a
complete destination can survive without a successful receipt. Verify
the staging exit and provenance independently, exclude concurrent writers
and preserve failed stages for inspection. Retry in a fresh directory.

The review remains `applicable: false`. No release or approval pin changed.
These checks grant no lab access, demonstrate no installed recovery and
leave the 32 retained markers unresolved.

## Changes during review, 15 December

At `d80d31278`, the offline reviewer returned success for six changes
injected after artifact verification, on both fresh review and replay.
The [regression](../../scripts/lab/test_release_n_lab02_install_v4.py)
changes the kernel mode to `0666`, replaces it with identical bytes on
another inode, adds a hard link, rewrites it at the same size with a
changed timestamp, introduces an unverified node agent or leaves an
interrupted transfer name. All 12 cases now fail without a receipt.
Replay succeeds again with the original inputs restored.

Run the four suites below from the checkout root.

```sh
for suite in lab02_install_v4 stage send ticket_fixture; do
  python3 -IB -W error "scripts/lab/test_release_n_${suite}.py" || exit 1
done
```

All 79 tests passed on macOS ARM64 CPython 3.12.13 and offline Linux
ARM64 CPython 3.12.16 as UID 65534 in the container. These synthetic
checks leave [LAB-18](../security/findings-register.md#lab-18) open.
Installed delivery and ownership checks before sealing remain unverified.
