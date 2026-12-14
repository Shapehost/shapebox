# Persistent Linux runtime lifecycle — integration contract

Current branch `codex/persistent-linux-runtime` builds on merged [PR #31](https://github.com/Shapehost/shapebox/pull/31), commit `f2c5fd8d1844e5c290b262f50e0d7abf09657312`, reviewed `f74543d9a256b79e15eeda9d4e3ed1f726d7281f`. Final run `service-split-c07c74805135` passed with cleanup and 196 matching hashes; PR #32 merged `d0b07244edae38b3978f934dd717ee5e9bd32b80`, reviewed `44513466459feaa8e85cd1b56d5b76a182613ac8`. Durable command receipt does not mean execution.

## Existing boundaries and refactor points

The helper configuration currently has a protected preflight file and optional smoke profile, plus exact peer UID and socket configuration. Its server cancels request handlers during shutdown and waits up to 25 seconds for cleanup; the systemd helper is `Type=notify` with a 40-second stop timeout. The smoke runner creates, probes and tears down a guest within one request lifetime. Persistent machines must not inherit that request-lifetime teardown behavior.

Extract reusable artifact verification/cloning, jailed launch, isolation inspection and verified teardown primitives while preserving the existing smoke behavior. Add a separately configured trusted runtime profile and a service-owned manager. Persistent launch remains disabled unless that profile is configured. Unprivileged inbox content cannot supply arbitrary root paths or executable commands; resolve artifact digests through the protected profile.

## Start, inspect and stop contract

Consume a complete immutable inbox command and obtain fresh control-plane execution authorization bound to its digest, node/generation, assignment epoch and retained reservation. Historical ACK is not fresh launch authority. The root helper must verify the trusted authorization boundary; a boolean supplied by the unprivileged agent is insufficient. The implementation uses a dedicated Ed25519 execution grant and root trust containing `node_id` and `public_key`. A separate grant-signing key from the certificate authority is mandatory. The control plane requires current authority and received ACK. Grants have a 90-second maximum lifetime; expiry is checked after fresh local generation observation and against the startup deadline.

Recheck actual local capacity and resource profile immediately before launch, accounting for all owned active reservations and safe cleanup headroom. Operator-declared budgets and smoke-tested artifact identity do not qualify arbitrary memory/vCPU/disk profiles. Persist durable runtime intent before side effects, clone distinct writable root/data disks and launch one owned jailed child. Bind runtime observations to machine/operation/assignment, not PID alone.

The manager owns the child independently of an HTTP request. Losing a start response or disconnecting a client must not stop an already committed running machine or cause another launch on exact retry. Inspect returns actual owned-child state and durable lifecycle state. Stop targets the exact owned runtime, waits for verified termination and records cleanup before reporting stopped. Retain root/data disks for future start; release running memory/CPU only after verified exit, while disk accounting remains until deletion is verified.

Use explicit prepared, launch-intent, running, stopping, stopped and uncertain states with immutable identity and monotonic transitions. On helper restart without provable process ownership, report uncertain and block start/destructive cleanup. Do not adopt or signal a remembered PID. Graceful helper shutdown must stop owned children within the service budget and persist the observed outcome; forced shutdown cannot be rewritten as verified cleanup.

## Required acceptance

Prove actual guest boot, resource/isolation checks, a persistent write, client disconnect survival, exact start replay without another process, inspect, explicit stop/replay and retained disk contents. Exercise lost replies, concurrent commands, stale authorization, changed assignment/generation, local resource exhaustion, helper shutdown and restart with unfinished launch intent. A no-NIC first lifecycle slice must remain visibly scoped and cannot satisfy tenant-networking acceptance.

Control-plane observed state and reservation changes require authenticated, generation-bound runtime evidence. Reservation expiry or heartbeat loss alone never proves termination or permits cross-host reassignment. Complete reconciliation, tenant networking, delete, two-host scheduling, original M0 qualification and remaining M1–M7 gates remain open.

## Verified initial profile

The first profile is fixed: one active runtime, one vCPU, 256 MiB guest memory plus 512 MiB overhead (768 MiB cgroup limit), 256 MiB disk allocation plus 512 MiB snapshot headroom, and no NIC. Local admission requires writable XFS free space of at least 768 MiB plus 512 MiB for each retained runtime, and at least 1,024 MiB available memory. This is a constrained initial resource profile, not generalized scheduling support.

The qualification profile's `RestrictedNetwork: true` describes its smoke qualification; the persistent runtime itself has no NIC. Do not infer network access from that profile field. API/vsock endpoints are anchored through owned file descriptors. Process ownership uses pidfd/proc checks, with Wait deferred until Stop; no adoption follows an uncertain restart. The service-owned manager allows request disconnect without terminating the running guest. The final report verifies disconnect survival, same-child replay, stop and shutdown/restart history for this bounded profile.

Explicit node commands are `runtime-start`, `runtime-inspect` and `runtime-stop`, using `--operation` with an already received operation ID. They consume the durable command inbox. Stopping retains writable disks. The control plane remains observed pending and reservations are not released in this slice; authenticated controller reconciliation is the next integration step. Do not report a control-plane Running transition from local runtime output alone.

Under [decision A2](../decisions-brief.md), access to the runtime helper
socket permits a local stop by operation ID alone. Restrict socket access
accordingly. A process with that access and a known ID can interrupt a
runtime on this host even without a control-plane grant. The controller's
`authorized-stop` route still requires a valid grant. This availability
risk is tracked in [SEC-76](../security/findings-register.md#sec-76).

See the [runtime report](../reports/m2-persistent-linux-runtime-2026-11-07.md) for the evidence boundary.
