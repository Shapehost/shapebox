# M7-01 local control-plane disaster-recovery drill — 2026-11-17

Scope: source implementation of the [disaster-recovery runbook](../runbooks/disaster-recovery.md)
exercised on a developer machine with owned, disposable containers. These are
**local measurements on a tiny data set**, not an installed lab drill, not a
capacity result and not a product recovery objective. No lab host, LAN parent
or cloud account was used.

## Environment

- Host: macOS, Docker via Colima `default` (aarch64, 6 vCPU, 4 GiB), shared
  with unrelated concurrently running workloads; its disk was 99–100% full
  during the recorded runs.
- Fixtures (owned, one internal network per run, removed with their anonymous
  volumes on exit): two PostgreSQL 16.16 servers (`postgres:16`, image
  `dd2bf3ce2dc8`) as separate source and target, a runner from the same image
  for `pg_dump`/`pg_restore` 16.16, SeaweedFS 4.53 (`ccad23e18639`) S3 on the
  runner's loopback. Drill work files on bounded runner tmpfs.
- Binaries: Go 1.27.3 linux/arm64, `CGO_ENABLED=0`, built from the commit
  named below by `scripts/lab/control_plane_dr_drill.sh`.

## Integration test (`control_plane_dr_drill.sh test`) — commit `82085fce`

`TestControlPlaneDisasterRecovery` passed (6.76 s), seeded through the product
admission → snapshot → publication flows with one real publication on the S3
fixture:

- refusals leave the target untouched (no schema, receipt or key files):
  missing artifact backend, a missing chunk, keys of another installation,
  missing key bundle, takeover without attestation; plus a non-fresh target;
- fenced restore: inventory/migrations verified, 1 node revoked, 1 certificate
  retired, 1 session revoked, keys installed `0600`, startup gate accepts it
  and rejects the original origin; a second restore into it is refused;
- post-restore mismatch (target-side event trigger alters `projects`): restore
  fails at `verify_and_fence`, nodes are fenced anyway, keys are not
  installed, and the incomplete receipt is rejected by the startup gate;
- takeover with a matching attestation keeps node identities and still
  revokes sessions.

The Go code is identical at `3584e6dc` (only the drill script changed). A
re-run at `3584e6dc` could not start because PostgreSQL reported "No space
left on device" on the shared VM disk; that run is not counted.

On the host at `3584e6dc`, `go test -count=1 ./...` reported no failing
package (69 packages with tests), `go vet ./...` passed, and
`GOOS=linux go vet -tags integration` passed for the changed packages.

## Measured drill (`control_plane_dr_drill.sh drill`) — commit `3584e6dc`

Each run: seed the source, export keys and back up with the CLI, verify the
backup (full artifact read-back), wait ~2 s and write one marker row, destroy
the source schema and server, then (`t0`) create the target database, restore
with `--mode fenced`, start the real control plane and wait for it to serve.

| Run | Backup CLI | verify-backup | Create target DB | Restore CLI | CP start → serving | **RTO** (`t0` → serving) | **Observed RPO** (marker write − `snapshot_at`) |
|---|---|---|---|---|---|---|---|
| 1 `09af8787` | 0.200 s | 0.286 s | 0.117 s | 1.209 s | 0.059 s | **1.385 s** | 2.470 s (marker lost) |
| 2 `05dc290a` | 0.228 s | 0.252 s | 0.101 s | 1.451 s | 0.056 s | **1.608 s** | 2.415 s (marker lost) |
| 3 `6289fc02` | 0.233 s | 0.308 s | 0.075 s | 1.223 s | 0.065 s | **1.363 s** | 2.524 s (marker lost) |

Restore stages (ms, runs 1/2/3): verify_backup 5/4/7, keys 1/1/1, artifacts
265/262/419, target_preflight 8/9/14, pg_restore 841/1098/683,
verify_and_fence 77/65/84. Backup stages: inventory 80/67/92, dump 92/79/104.

Data set: 90 tables, 116 rows, no sequences, dump ≈ 485 KB; one referenced
publication of 256 MiB logical size whose disks are mostly zero extents (zero
extents are reconstructed without object reads), so artifact verification
read only a few MiB. Every run restored the publication as restorable, left 0
active node identities and 0 unrevoked sessions, and lost exactly the
post-backup marker row (the observed RPO is the deliberate 2 s gap plus
backup/verify time, by construction of the drill).

Startup-gate negatives, all runs: impersonating original origin, wrong
execution key, tampered (`completed:false`) receipt and missing receipt were
each refused before serving with a fixed, non-secret message.

`results.json` SHA-256 (operator scratch, not in Git; contains no
credentials or key material): run 1 `a660fad1e0a588195583c6ac4d9aac7761759b16fa54036acb3786bd5033aedd`,
run 2 `48c5fec000db742b54cdd1e28db0c7e1c22117af59cf32f936daafa9257784ba`,
run 3 `1a2eff3e5e320c85e4c6773ac5e73ecbf0dea20435228ca4ec95318e8f6a5a61`.
Each run's `cleanup.json` reported 0 remaining owned containers and the
network removed.

## What the numbers do not include

RTO excludes detection and the decision to recover, provisioning a PostgreSQL
server (already running here), DNS/endpoint changes and node re-enrollment
after a fenced restore. Restore and verification time scale with metadata
size and with referenced non-zero artifact bytes; these local values must not
be used as objectives. RPO in production is governed by backup frequency.

## Failed and discarded attempts (retained here for honesty)

- Four runs at `bb759be5` failed seeding: SeaweedFS refused volume growth
  ("Not enough data nodes found") because the shared VM disk was full. Earlier
  harness runs had leaked anonymous PostgreSQL/SeaweedFS volumes because
  `docker rm -f` does not remove them; 52 volumes matching only this harness's
  four-volume signature and run times were identified by content and removed.
  The harness now uses `docker rm -v` and an explicit S3 free-space floor.
- One run at `bb759be5` was correctly refused by the backup's 1 GiB free-space
  preflight on the full disk; drill work now lives on runner tmpfs.
- Three drill runs at `82085fce` exited before restore because `docker cp`
  cannot write into a tmpfs mount; fixed at `3584e6dc`.
- Development runs before `bb759be5` (version-string parsing, snapshot
  sizing) are superseded.

## Remaining gates

Installed lab drill on the reviewed release with realistic metadata and the
lab object store; key custody decision D-04 (wrapping-key/bundle custody, CA
and execution-key rotation); object-store durability and stated recovery
objectives (D-05/D-06); restore through a non-superuser managed PostgreSQL role.
