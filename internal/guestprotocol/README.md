# Guest protocol v1

Linux guest service over AF_VSOCK port 1024 (`guest-agent --port=1024`). Only host CID 2 peers are admitted. Host identity, generation and project authorization belong to the host/gateway; a guest's own identity claims are never authoritative. There is no TCP listener or external port.

Each connection carries one uint32 big-endian byte length followed by UTF-8 JSON, at most 65536 bytes, and one response in the same framing. Unknown fields and trailing JSON are rejected. Example readiness request: `{"version":1,"id":"probe","op":"ready"}`. Response capabilities are `ready`, `exec-v1` and `clock-sync-v1`.

Exec requires an explicit absolute executable argv[0], argv list, numeric uid/gid, environment list (empty means empty, not inherited), absolute cwd, timeout_ms (1–30000), and max_output_bytes (1–16384). `exec` is nested within a request using `op:"exec"`. No shell interpretation is performed; deliberately invoking a shell remains possible inside the guest. Supplementary groups are cleared. Combined stdout/stderr capture is capped; JSON byte fields are base64. The response records exit_code, timed_out, canceled and truncated. Output continues to drain after the cap to avoid pipe deadlock. Process-group cancellation terminates ordinary descendants; deliberately daemonizing tenant processes require future guest cgroup ownership and are not sandboxed by this protocol.

Eight connections maximum, 35-second connection deadline, 500ms pipe-drain WaitDelay. SIGTERM/SIGINT cancels server-wide context, closes active connections, kills ordinary command process groups and waits up to two seconds for workers to reap. A shutdown timeout is reported as an error. This first protocol has no PTY, file service, quiesce/resume hooks, per-command guest cgroup, or durable session semantics. Root requests are allowed because host authorization must control access, and tenants already control the guest. A guest agent is not a host security boundary.

The vsock wrapper uses Linux raw sockaddr_vm socket calls and Go's pollable os.File deadlines. Supported builds: linux/amd64 and linux/arm64. Tests exercise strict framing, malformed input, explicit identity, non-interpolated argv, output/timeout bounds and environment rejection. Kernel-level vsock reachability must additionally be tested in the actual microVM.

## Protocol v2: long-running exec jobs

Version-1 frames, including `exec`, are unchanged byte for byte. When the
listener runs the job manager (every `Serve*` entry point), the version-1 `ready`
response appends two capabilities: `protocol-v2` and `exec-job-v1`. A host must
see both before it sends any version-2 frame. A guest without them gets nothing
more, and the host records a typed `unsupported_by_guest` refusal. The host
never falls back to the bounded exec. A v1-only agent refuses a version-2 frame
before any handler runs: its strict decoder rejects the unknown `exec_job`
field (`invalid_frame`).

Version-2 frames carry `op` `exec_job_start`, `exec_job_status` or
`exec_job_cancel`. `id` must equal `exec_job.job_id` (32 lowercase hex), and
`exec_job.agent_epoch` must equal the listener epoch from `ready`
(`pty_agent_epoch`); otherwise the answer is `stale_incarnation`. Start carries
the absolute argv, explicit numeric uid/gid, environment (empty means empty),
absolute cwd, `max_runtime_ms` (1000–21600000) and `tail_bytes` (1–8192 per
stream). Status and cancel carry nothing else. Any other payload is
`invalid_request`. Responses have version 2 and `exec_job` status: `state`
(`running`, `exited`, `canceled`, `timed_out`, `start_failed`), `exit_code`,
the most recent `tail_bytes` of stdout and stderr, total byte counters,
`truncated`, `cancel_requested`, `elapsed_ms`, `request_sha256` and
`agent_epoch`. Errors: `exec_job_not_found`, `exec_job_busy`,
`exec_job_conflict` and `invalid_exec_job`.

Jobs belong to the listener's work lifetime, not to a connection. Start is
idempotent by job ID. An identical payload (SHA-256 of the JSON with the
environment sorted, `ExecJobRequestSHA256`) returns the existing job with
`replayed: true`; a different payload is `exec_job_conflict`. At most 4 jobs
run and 32 records are kept. Finished records are kept 1 hour, and the oldest
finished record is evicted when the table is full. The hard runtime is a
SIGKILL to the process group. Cancel sends SIGTERM to the group, then SIGKILL
after 2 s. Agent shutdown kills every job and waits up to 2 s. Leftover group
members are killed when the leader exits. A process that deliberately leaves
its group is not contained (no per-job cgroup). Output keeps draining after the
tail is full.

Tests: `exec_job_linux_test.go` (negotiation and v1 encoding, old-guest refusal,
a 45 s job beyond the bounded exec cap, truncation, cancel with and without
SIGTERM handling, hard-runtime kill, concurrency cap and eviction, start
failure, shutdown reaping).

## Host clock correction

After restore, a trusted host can send `{"version":1,"id":"clock","op":"clock_sync","clock":{"unix_seconds":1793923200,"nanoseconds":123456789}}`. Seconds must be at least 2020-01-01 UTC and strictly before 2100-01-01 UTC; nanoseconds must be 0–999999999. Missing/invalid clock payloads and mixed exec/clock payloads are rejected. This operation must remain host control traffic, never a tenant-facing clock-setting API.

The guest calls Linux `clock_settime(CLOCK_REALTIME)` and echoes the timestamp accepted by that syscall in `clock`; the echo is not a measurement of response-time wall clock. A privilege/kernel rejection returns `clock_set_failed` without success payload. Canceled requests return `request_canceled` before the syscall. Only the guest wall clock changes; Go monotonic execution deadlines remain independent. The host must supply trusted current time, account for transport latency, serialize corrections with its restore/readiness workflow, and verify skew separately. This operation provides no NTP, drift estimation, or concurrent clock-update ordering guarantee.

Clock tests inject a private setter and never change the machine running tests. Boundary, malformed range, mixed-operation, cancellation and syscall-error paths are covered; the real setter requires isolated-guest integration verification.

### Opt-in network rebind foundation

`--firecracker-network-rebind --firecracker-shutdown` enables
`network-rebind-v1` only when explicitly selected for a qualified static `eth0`
image. The default server does not advertise or accept rebind. Existing image
builders and host checkpoint NIC guards remain unchanged.

`network_rebind` carries a typed `network` request binding the resume operation,
command hash, target runtime, guest boot, listener PTY epoch, staged claim hash,
and exact source/target pool configuration. Its `generation` is a **listener RAM
rebind sequence starting at 1**, independent of control-plane machine generation.
Each subsequent successful rebind increments it, up to 1024. Host integration
must retain this sequence separately; the first warm resume is not sequence 2.
The guest binds the supplied host authority identifiers into its receipt; it does
not independently authenticate control-plane authority or attest the host gate.

Before the first mutation, the source must already have the exact pool IPv4/MAC,
default and connected routes, one permanent gateway neighbor, IPv6 disabled, and
a plain root-owned `/etc/resolv.conf` containing exactly `nameserver 1.1.1.1\n`.
Current image qualification does not establish this new profile. Network managers
must be disabled by future image qualification; no fallback configuration is
performed on an unqualified source.

The listener retains a pending request after any partial failure. Only its exact
retry may finish; a successful replay reads back state without changing it. Agent
restart changes the epoch and does not reconstruct the sequence from disk.
Reconfiguration uses fixed `ip`/`sysctl` arguments for `eth0`, removes old IPv4
routes, addresses and permanent neighbors, sets the target MAC/IP and fixed
IPv6/DNS policy, then brings the guest link up before installing the default
route and permanent gateway neighbor. Linux requires that link-up to create the
connected subnet route; it is not permission to open the separate host egress
gate. The coordinator verifies the complete resulting state before acknowledging.
Failure never acknowledges success or asserts rollback. The host must keep its
staged egress gate closed until it validates the exact successful guest receipt.

Unit and wire tests use simulated kernel command responses. They do not qualify
actual link-down route installation, permanent neighbor flushing, virtio MAC
reset behavior, real namespace gating, or networked microVM checkpoint restore.
Those require separate isolated Linux and microVM acceptance before integration.

The opt-in `TestNetworkRebindRealNamespace` regression requires Linux root and
`/usr/bin/unshare`, `/usr/sbin/ip` and `/usr/sbin/sysctl`. Run a compiled test binary
with `AGENTS_CLOUD_TEST_NETWORK_NAMESPACE=1` and
`-test.run='^TestNetworkRebindRealNamespace$'`. It execs a child in a fresh anonymous
network namespace, checks that only loopback exists before any mutation, creates
only disposable dummy interfaces there, and verifies slot 1 to 2 rebinding plus
an unchanged peer. Resolver hooks are injected: this test does **not** verify DNS
file publication, packet delivery, host egress gating or microVM virtio behavior.
The test is skipped unless explicitly enabled; it creates no named namespace.
