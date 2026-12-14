# Upgrade retry during witness outage, 14 December 2026

At `f66e277de5f46d8536a3fc8ca504adbb1055df56`, a
[PostgreSQL test](../../internal/machines/upgrade_refresh_integration_test.go)
simulated losing the reply to a committed class (ii) grant. The test
signed a synthetic payload with a disposable key and seeded one committed
entry through the internal append transaction. Each retry started with
the old checkpoint and the same administrator, request key and inputs.
No retry had the release archive. A simulated witness reconstructed the
next checkpoint from the original response independently of the database
under review.

| Refresh condition | Result |
| --- | --- |
| Witness returns an error alongside the correct next checkpoint | The error propagates. No grant bytes are returned. |
| Checkpoint stays unchanged or substitutes installation, execution public key or key ID | Conflict, no bytes. |
| Witness supplies the wrong byte count, digest or a future sequence | Conflict, no second refresh or grant bytes. |
| Witness recovers and supplies the matching committed checkpoint | One refresh, then the original signed bytes including the original expiry. |
| Administrator loses platform authority or becomes disabled while the witness is consulted | The account update completes while the callback runs. The issuer refuses the replay and the next retry. That retry never reaches the witness. |

Each case checked the stored sequence, canonical byte count and head
digest, one issuance, one outcome and one authorization event. Direct
account changes simulated authority loss in the fixture. The test checks
the [internal issuer](../design/upgrade-issuer-storage.md#transaction).
It supplies no authenticated remote witness, release approval or installed
apply evidence. INS-01 and CKP-09 remain open.

## Reproduction

All 38 selected machine tests passed three times with the race detector
and no skips. All seven portable issuer tests also passed three times.
The clean archive runs used Go 1.27.3 on macOS ARM64 and disposable
PostgreSQL 16.16 on a private Unix socket. Configure
`SHAPEBOX_TEST_DATABASE_URL` for a disposable database before running.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m -run '^TestUpgrade.*$' ./internal/machines
go test -p 1 -race -v -count=3 -run '^TestUpgradeIssuer' ./internal/serviceinstall
```
