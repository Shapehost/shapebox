# Node enrollment and inventory — 6 November 2026

The [real-process receipt](evidence/m1-node-enrollment/node-enrollment-794d126f39a4.json) records passing run `node-enrollment-794d126f39a4` in 0.708127 seconds with cleanup verified. Actual control-plane and node-agent processes ran inside the same isolated lab VM. The receipt binds source, three binary hashes and harness SHA-256 `8084adeb52ec0d993841788dd1328beec0d58154f5be56b02afb33c4cacb0572`. Exact source `5b1ad7c` passed review with no blocking findings and hash verification; [PR #11](https://github.com/ccycv/agents-cloud/pull/11) merged as `870ea47`.

Ticket issuance replay returned metadata without recovering raw credentials. Matching CSR redemption replay returned the exact certificate and existing node identity. A request without a client certificate was denied with HTTP 401. The enrolled node reported sequence 1 in `Validating`, with capabilities explicitly marked `reported_only`.

The control-plane process restarted from PID 145037 to 145060; a fresh agent process retained the same key/certificate and advanced to sequence 2. Revocation then caused a heartbeat HTTP 403. Inventory reported `Revoked` with sequence still 2, demonstrating that the rejected heartbeat did not update it. No node was promoted to Ready or scheduled.

## Tests and preserved failure

Root reports focused race/integration checks passed for `internal/enrollment`, `internal/httpapi`, `internal/nodeclient`, `internal/nodepki` and `cmd/vmctl`, followed by passing full vet. The executed focused commands used Go 1.27.3 and PostgreSQL 16.15:

```sh
go test -p 2 -race -tags integration -count=1 ./internal/enrollment ./internal/httpapi ./internal/nodeclient ./internal/nodepki ./cmd/vmctl
go vet -tags integration ./...
```

The first integration attempt exposed PostgreSQL SQLSTATE `42P08` parameter-type ambiguity. It was corrected before these passing checks and the live smoke; the failed attempt is retained here rather than represented as a clean first run. Focused race results: enrollment 4.087s, HTTP API 1.673s, node client 1.044s, node PKI 1.080s and vmctl 1.013s. The earlier full unit suite passed; this focused rerun covers the SQL correction and added transport/client checks.

Coverage includes ticket admin/scope/idempotency constraints, concurrent same-CSR replay, different-CSR rejection, transactional rollback, expiry after row-lock waits, stale sequences, certificate identity/expiry and revocation. The runtime smoke additionally verifies actual TLS transport, server restart and agent persisted identity. Its subsecond duration is a small local test observation, not an enrollment performance SLO or cross-host qualification.

## Scope and remaining gates

[Setup guide](../node-enrollment-setup.md). Nodes are `Validating`; reported CPU/KVM facts are not trusted smoke qualification. Certificate rotation, ticket cancellation, audit stream, installer/preflight/apply, Ready promotion, scheduling, host commands and remote-generation fencing remain open. The issuer initialization syncs its files and directory but not the newly created directory entry in its parent; power-loss durability of issuer provisioning remains a follow-up. Certificates last one hour in this increment; unattended continuity is not claimed without rotation. Original independent dedicated-host and Android full-VM/checkpoint/100-cycle requirements remain open. This is no production deployment or full M1 exit.

Root's post-run read-only parent preservation check found all eight baseline containers and all 55 baseline services running, with normalized nftables rules unchanged. Runtime mutations were confined to the isolated lab; this observation does not replace later checks for future experiments.
