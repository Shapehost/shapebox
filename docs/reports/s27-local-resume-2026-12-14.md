# S27 local checkpoint boundaries, 14 December 2026

At `26bef47c4211f96cf2bb5ee974176a46fd0fa9c0` six new tests cover the
four baseline cases in [M5-06 §8, S0](../design/m5-06-durable-suspend-fenced-recovery.md#8-slices).
All six passed twice. Production code was unchanged. These results cover
local refusals and a revocation limitation. Export, source fencing, import
and recovery on an independent second host remain open.

## What the tests establish

- [Claim and decode](../../internal/checkpoint/local_resume_test.go).
  `TestLocalClaimRefusesForeignHostAndBoot` changes the host and the boot
  independently after recording source exit. Both claims return
  `ErrConflict` without consuming the one fresh local claim.
  `TestDecodeManifestRequiresLocalOnly` round-trips the local manifest and
  requires `ErrManifest` and an empty result for `durable`, `remote` and
  an empty string.
- [Linux launch](../../internal/hostruntime/checkpoint_local_resume_linux_test.go).
  `TestLocalLaunchRefusesForeignHostAndBoot` observes valid but mismatched
  identities. Both stop at `ErrRecoveryRequired`. Only the exact identity
  reaches the missing workspace and returns ENOENT. No guest starts.
- [Resume admission](../../internal/machines/checkpoint_local_resume_integration_test.go).
  `TestLocalResumeUsesMachineNode` adds a second qualified node after
  suspension and uses its ID as the idempotency key. Admission and replay
  keep the original node on the command, machine, attempt and incarnation.
  [HTTP](../../internal/httpapi/checkpoint_local_resume_integration_test.go)
  `TestLocalResumeRejectsNodeSelection` submits a real historical resume
  key. Naming either node in the request gets 400. The key alone gets 202.
- [Revocation](../../internal/checkpointpublication/revoke_integration_test.go).
  `TestNodeRevocationLeavesBucketCredentialUsable` grants a publisher
  holder and revokes its node through the runtime database role. The
  committed node is revoked and the holder withdrawn without a rotation.
  Two independent clients using the same disposable MinIO credential
  each wrote a different three-byte synthetic object, one before and one
  after revocation. The fixture uses a generated MinIO server credential
  and a synthetic destination identity. It exercises no external provider
  IAM. A control-plane withdrawal alone cannot prove loss of bucket access.

## Mutation checks

The following changes were made in disposable archives only.

| Change | Observed failure |
| --- | --- |
| Copy manifest boot ID over the observer's boot ID immediately before the Linux comparison | The boot subtest reached ENOENT. The host and local controls still passed. |
| Mask the boot ID the same way before the store claim comparison | The boot subtest got a fresh claim. The subsequent local claim had already been consumed. |
| Permit `durable` alongside `local-only` | Decode returned success for the durable bytes. |
| Allow `node_id` in the HTTP body, forward it through the request key and override the loaded node when the key names either fixture node | The foreign and local HTTP requests reached 403 and 409 respectively. Direct admission with the foreign key failed with machine access denied. |

The first three mutations used the production sources at `cca61fda6`
with the new test files. The placement mutation used `26bef47c4`.
These changes test whether the named assertions detect a removed guard.
They do not establish that a later guard would permit a foreign launch.

## Reproduce

Use Go 1.27.3. Point `SHAPEBOX_TEST_DATABASE_URL` at a disposable
PostgreSQL superuser database for the role fixture and
`SHAPEBOX_CHECKPOINT_MINIO_BIN` at an absolute path to a trusted local
MinIO executable. The run used PostgreSQL 16.16 on a private Unix socket
with TCP disabled and the [loopback MinIO fixture](checkpoint-publication-2026-12-14.md#reproduction-and-limits).
Check for skips when either prerequisite is missing.

```sh
go test -race -v -p 1 -count=2 -tags integration -timeout=5m \
  -run '^Test(LocalResumeUsesMachineNode|LocalResumeRejectsNodeSelection|NodeRevocationLeavesBucketCredentialUsable|NodeRevokeWithdrawsPublicationCredentialHolders|LocalClaimRefusesForeignHostAndBoot|DecodeManifestRequiresLocalOnly)$' \
  ./internal/checkpointpublication ./internal/machines ./internal/httpapi ./internal/enrollment ./internal/checkpoint
```

All twelve top-level executions passed on Darwin arm64, including the
existing enrollment holder test. For the two Linux arm64 executions,
build a static test binary and run inside a fresh network-disabled Linux
container with a temporary machine ID and only its binary directory
mounted read-only, as in the [paired fixture](s39-linux-guards-2026-12-14.md#reproduce-the-paired-test).

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -trimpath -o "$d/bin/launch" ./internal/hostruntime
# Inside the disposable container
/fixtures/launch -test.v -test.count=2 -test.run '^TestLocalLaunchRefusesForeignHostAndBoot$'
```

Integration-tagged vet passed for checkpoint publication, HTTP,
machines and checkpoint. Linux arm64 vet passed for hostruntime.
The temporary server, containers and archives were removed.
