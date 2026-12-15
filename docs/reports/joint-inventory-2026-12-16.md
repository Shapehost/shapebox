# Joint SQL and Linux inventory review, 16 December 2026

**Three complete ARM64 runs passed** at `9f308b018cb622bb7e9a76a58cacbb915251755a`.
Both histories passed the locked review and both refusal checks. The Linux
reviewer compared the exact inventory body and Ed25519 signature from the
PostgreSQL test against the journals of the same disposable workspace.

## Reproduce

Use the cited revision and run as a non-root user from the checkout.
The [runner](../../scripts/lab/teardown-joint-test.sh) needs Bash, Git,
tar, Go 1.27.3 with dependencies available and a working host race detector,
and PostgreSQL 16 tools (`initdb`, `pg_ctl`, `createdb`) on PATH.
The Docker CLI must resolve `colima` to a local Unix socket. The running
Linux engine must already have
`alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc`.
The runner accepts ARM64 or AMD64 images and never pulls one.

```sh
scripts/lab/teardown-joint-test.sh colima
```

Check for `PASS` on `TestTeardownJointOrdinaryInventory/single`,
`TestTeardownJointOrdinaryInventory/restart` and their parent. The host
runs the SQL test with race detection. The two Linux binaries are
cross-compiled with the integration tag and CGO disabled.

The runner creates a private PostgreSQL cluster under `/tmp` with TCP
disabled. Each case starts a separate container with no network, a
read-only root, two CPUs, a 1 GiB memory limit and disposable tmpfs mounts.
It streams the binaries and test data into the container. No host paths,
Docker socket, database URL or SQL signing keys enter the container.
Exit handlers remove the test containers, stop PostgreSQL and remove
the temporary directory.

## Evidence shared across the two processes

The [Linux fixture](../../internal/hostruntime/teardown_joint_linux_test.go)
creates a synthetic qualification bound to its workspace. The
[SQL test](../../internal/machines/teardown_inventory_joint_integration_test.go)
uses that receipt and artifact policy to admit a machine. The store issues
the command IDs and digests. Linux returns the running observation, then
uses the runtime stop and deletion writers for the authorized operations.
SQL records those same observations and receipts.

| Case | Disk owner | Final operation |
| --- | --- | --- |
| `single` | Original create | The original boot stops and is deleted. |
| `restart` | Original create | SQL admits generation two after the first stop. Linux hands off both retained disks, reports a distinct boot, stops again and deletes the restarted head. |

The restart uses the [disk handoff](../../internal/hostruntime/teardown_restart_linux_test.go)
with a test copy function and two 32 KiB fixture disks. The SQL test checks
the original owner, final head and exact digests of the final stop and
deletion. Both sides can wait up to five seconds for clock skew before
reviewing an observation or signed issuance. The timestamps remain intact.

The Linux planner supplies the sealed installation plan digest before
signing. A [restricted SQL reader](../../internal/machines/teardown_inventory_export_integration_test.go)
reconstructs assignments from audit rows. The test process signs the
inventory and answers witness challenges with separate temporary keys.
The [node comparator](../../internal/nodeteardown/teardown_joint_linux_test.go)
reads the local terminal evidence independently and verifies the accepted
qualification. It checks the signed bytes, owner list and digests of the
assignment checkpoint, inventory request and filesystem graph.

## Checks in each history

- The successful review holds one exclusive DATA lock across the initial
  planner build and rebuild. It checks three local walks, three distinct
  witness challenges, four checkpoint reads and five drain checks.
- A second review replays the last valid witness response against a fresh
  nonce without contacting the witness again. It refuses before the first
  local walk.
- A third review gets a **fourth genuine witness response**. Only the local
  deletion digest in a copy of the observation has changed. The valid
  witness response cannot make that substituted digest match the export.

Both refusals return zero review evidence. The test checks lock release
after each review and verifies that the signed input and retained workspace
remain unchanged.

## Limits

The store, audit rows, journal writers, filesystem inspection, installer
lock, drain checks and planner rebuild run against disposable resources.
The launch, shutdown backend, qualification, host facts, service states,
enrollment and operator decision are simulated. The fixture derives the
audit anchor and tip from its own database and controls both signing keys.
Independent witness custody and production transport remain untested.

The run covers one ordinary owner per case. It does not cover paired
snapshots, restored forks, warm checkpoint resumes or multiple restarts.
No guest boot, installed systemd workflow, destructive teardown or purge
was exercised. A successful preview grants no deletion authority.
