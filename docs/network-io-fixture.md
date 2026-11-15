# Controlled network I/O fixture

Status: implementation and bounded local validation complete. The authorized Hetzner endpoint is deployed, and the outer lab VM passed 20 authenticated exchanges; see the [deployment evidence and cleanup runbook](hetzner-network-endpoint.md). Restricted microVM NIC continuity across checkpoints remains pending. Endpoint readiness does not establish networked warm restore or M5 acceptance.

The existing restricted policy permits public IPv4 TCP ports 80 and 443, with DNS only to `1.1.1.1`. Private, loopback, shared/CGNAT, metadata, documentation and reserved destinations remain denied. A local loopback fixture is useful for protocol tests but is not reachable through the tenant policy and is not evidence that tenant networking works. See [the restricted network contract](../scripts/lab/NETWORK.md).

## Endpoint prerequisite

An actual run requires an explicitly authorized, isolated public endpoint with a known owner and bounded lifetime. The current endpoint is the dedicated Hetzner CPX02 documented in the [deployment runbook](hetzner-network-endpoint.md). Existing application servers are not candidates for implicit repurposing. Endpoint setup must keep credentials outside Git, command-line arguments, reports and logs. HTTPS on port 443 with normal certificate verification is preferred. An explicitly supplied CA may be used; disabling certificate verification is not supported. HTTP on public port 80 may carry only this authenticated deterministic, non-secret fixture workload. HTTP provides no confidentiality; request and response HMACs authenticate content without transmitting the shared secret.

The client must resolve and validate the endpoint once and pin the accepted public IPv4 destination for the run. DNS rebinding, redirects, environment proxy settings and URL credentials must not bypass endpoint validation. Loopback access is an explicit local-test mode, never the public qualification mode.

## Protocol acceptance contract

The protocol is strictly sequential `POST /v1/exchange` for one configured 32-character hexadecimal run ID. A request carries `version`, `run_id`, `sequence`, base64 `payload` and `payload_sha256`. The response carries the matching identity and request digest, base64 `response`, `response_sha256`, a UTC `committed_at` and an HMAC. Deterministic payloads are derived from the run, sequence and direction. Default payload size is 32 KiB, with a 64 KiB maximum.

A successful acknowledgment means the server has durably committed the latest sequence before responding. Repeating the latest sequence with identical content returns the same receipt, including its original timestamp after a restart. Older, out-of-order or conflicting requests fail with HTTP 409. This is bounded latest-request replay, not a historical idempotency archive. Concurrent duplicates must not create competing committed outcomes. The journal retains only latest committed metadata, binds the run configuration, and caps accepted sequences at 200,000 by default without eviction.

Authentication uses a 64-character lowercase hexadecimal shared secret loaded from a restricted credential file. The key is never transmitted as a bearer token or plaintext. Domain-separated request authentication binds the HTTP method, path, run, sequence, payload size and payload digest. Response authentication binds the request identity, committed timestamp and response digest. Canonical encodings and constant-time MAC comparison are required. Authentication is required before accepting workload data. Request and response bodies, active requests, total retained records and run duration are bounded. The server must fail closed on malformed, foreign, inconsistent or partially committed journal entries rather than silently acknowledging missing durability. Interrupted writes must not become successful acknowledgments on retry without completing the durability contract.

The client starts at sequence 1 and keeps its advancing sequence in RAM. It refuses an existing evidence ledger and does not reconstruct or resume the counter after a process restart. A future warm restore must preserve the original client process and its in-memory sequence; only its latest uncertain request may be retried. This preserves the distinction between RAM continuity and cold reconstruction. The client validates the response identity and digest, bounds response reads, uses bounded timeouts and retries only the same logical request after an uncertain result. Credentials must not appear in diagnostic output. Bounded progress may include the authenticated deterministic, non-secret response receipt; this is not a channel for application data. Journals and credential files use restricted permissions and reject unsafe filesystem object types.

## Validation boundaries

Local tests must cover authentication rejection, body limits, same-key replay and conflict, concurrent duplicates, restart recovery, interrupted persistence, bounded capacity, malformed receipts, redirects, proxy bypass and endpoint address rejection. Loopback tests establish only this protocol and its client behavior. They do not establish public TLS deployment, guest egress, network throughput or checkpoint continuity.

A later installed acceptance must preserve one guest workload identity across consecutive checkpoints, verify acknowledged network data against the controlled endpoint, exercise sustained traffic around suspend and resume, and retain exact source/run/receipt evidence. It also requires normal final cleanup and independent preservation of unrelated applications and host policy.

Networked warm restore still needs a separate staged-restore design for guest IP/MAC identity, owned TAP/network allocation and readiness. The fixture does not authorize relaxing anti-spoofing, private-address denial or host-access restrictions to make a restored NIC work. Disk-only checkpoint evidence remains separate. Full M5 remains open until its remaining network, durability, fault and independent-host/storage gates have their own evidence.

## Endpoint operation

The standalone `lab-network-endpoint` defaults to loopback `127.0.0.1:18080`. It requires an existing owner-only `0700` `--state-dir`, a separate owner-only `0600` `--credential-file`, and the explicit `--run-id`. `--payload-bytes` and `--max-sequence` must match the intended client workload. The journal directory permits only its owned lock and committed state file; unknown or interrupted temporary entries prevent startup. An exclusive lock prevents competing server processes.

`--concurrency` defaults to eight handlers and is bounded at sixteen. The serving wrapper limits accepted connections to 32 and imposes header/read/write/idle deadlines. The latest committed metadata occupies at most 8 KiB; request bodies are limited to 128 KiB. Optional `--tls-cert` and `--tls-key` enable TLS. Changing `--listen` is an explicit operator action, not evidence of an authorized public deployment. No command here installs services or modifies firewall/network configuration.

## Client operation

The standalone `lab-network-io` client takes an explicit `--endpoint` origin, `--credential-file`, fresh `--run-id`, new `--root-ledger`, new `--data-ledger`, and new `--progress-file`. Public-mode root and data ledgers must be on distinct filesystems. Explicit local contract mode permits one filesystem and reports `different_filesystems: false`, without disk-isolation credit. Files are created exclusively with mode `0600`; a successful exchange is appended and synced to both ledgers before its sequence is reported as acknowledged. Each ledger is capped at 128 MiB, and progress separates verified request/response payload bytes from ledger bytes and connection attempts. A ledger failure stops the process and leaves evidence for inspection. It does not restart or silently repair uncertain history.

Work is bounded by `--requests` (default 200,000), `--payload-bytes` (default 32 KiB), `--interval` (default 250 ms), `--request-timeout` (default 10 s), `--retry-window` (default 2 min) and `--timeout` (default 12 h). `--local-contract-only` accepts only loopback destinations, marks the progress accordingly, and never earns public-network acceptance. The public mode accepts HTTP port 80 or HTTPS port 443 and pins one validated IPv4 address for all reconnects.

## Validation ledger

The following local results predate public deployment. The later outer-lab public result is recorded separately in the deployment runbook; neither validates networked microVM restore.

Client implementation at `1e8582d` passed the following local checks, reported by its implementing agent:

- `go test -race ./internal/labnetwork -run TestClient -count=1`: passed in 2.754 s.
- `go vet ./internal/labnetwork ./cmd/lab-network-io`: passed.
- `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/agents-cloud-lab-network-io ./cmd/lab-network-io`: passed.

Server/protocol implementation at `0c8b4e4` passed the combined `go test -race ./internal/labnetwork -count=1` in 3.614 s, plus vet and diff checks, reported by its implementing agent. Coverage includes seven interrupted-write boundaries, four recovery-sync boundaries, concurrent identical requests, missing/replaced journal ownership files, interrupted initialization and request/connection bounds. Source review found two durability/ownership issues during implementation; the final source now completes recovery file/directory sync before replay and requires a complete lock/state pair with the lock device/inode authenticated in the journal. No blocking findings remained in the final source review at `0c8b4e4`.

Root's separate native CLI acceptance at unchanged source `0c8b4e4` passed in 8.260507 s on macOS arm64 loopback:

- Twenty exchanges completed with the same client PID `33091` and process start time.
- A graceful endpoint restart at sequence 3 changed server PID `32800` to `33471`. The client recorded four retries and two connections, continued in the same process, and finished at sequence 20.
- Both fsynced compact ledgers were identical at 7,611 bytes, SHA-256 `312c40c650aa0a8483e0a42b7372bbcb2b6a2073618eef2cc836af26b87c4b25`.
- The final server journal recorded sequence 20 with its lock inode preserved. All owned processes exited, and the private fixture directory and credential were removed.

This CLI acceptance used local contract mode on one filesystem. It proves graceful endpoint restart/reconnect with the existing client process, not SIGKILL recovery, separate guest disks, guest NIC continuity or public endpoint operation. Injected persistence failures remain separate unit-test evidence. No public endpoint was used; there is no deployed or guest-NIC acceptance claim.

Root also ran the complete `labnetwork` test binary on Linux arm64 in an isolated local Alpine 3 Docker container. The run passed with exit code 0 in 1.388879 s using `--network none`, a read-only root filesystem, one CPU, 256 MiB memory and a 128 MiB tmpfs. All nine pre-existing running container IDs remained unchanged (eight user containers and one previously owned PostgreSQL fixture), and the newly owned test container was removed. This adds Linux contract execution evidence; it does not establish public endpoint, guest NIC, power-loss or physical-disk durability behavior.

Curated raw results and logs are indexed in [the network fixture evidence index](reports/evidence/network-io-fixture/index.json). Source implementation remains `0c8b4e4`; subsequent documentation and evidence commits do not extend the acceptance scope.

The 200,000-exchange cap covers a full twelve-hour process at the unchanged
250 ms minimum interval (at most172,801 exchanges before network/fsync costs).
A maximal compact receipt is388 bytes, so200,000 receipts require77,600,000 bytes
per ledger, below its128 MiB limit. The server still retains only the latest
request/receipt, and client records stream to disk; the sequence increase does
not accumulate payloads in memory. The managed harness verifies at least160 MiB
available on each guest filesystem before uploads (128 MiB ledger plus32 MiB
reserve). It records actual free bytes. Existing witness journals bind their
original sequence cap: provision a fresh reviewed run/state for200,000 exchanges,
never rewrite a prior100,000-cap journal in place.
