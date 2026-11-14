# Resource-envelope implementation — 14 November 2026

Fresh installed-runtime acceptance **passed** as run `eaf9219c9536` at source `5f34677ec10b29902b5295bad1b4ef67684624af` in **376.819748 seconds**, with 28 guest commands and verified cleanup. Product code remains the reviewed/Linux-tested `9b1790c3a8d84542652d6d6fb17568bf79337de7`; later source changes are harness corrections. Original milestone exit gates remain open.

The [contract](../resource-envelope.md) adds explicit installer opt-in, helper-observed generation evidence, configured fleet ceilings and an administrator policy pin. Existing configuration/plan bytes remain compatible when opt-in is absent. Qualification memory is counted inside the runtime budget exactly once. Fresh authority requires current matching evidence; historical cleanup retains its existing authenticated ownership contract.

Node/helper/installer and CP changes received cross-agent source reviews with no blocking findings. The CP review covered pin preservation, all three capacity dimensions, maintenance-only disable and historical cleanup. The helper review at the product revision covered seven-path effective limits, process/cgroup observation fencing, stable generation and legacy installer behavior.

## Local validation

Focused resource-envelope race tests passed for hostruntime, localhelper and serviceinstall. Full hostruntime and localhelper race tests passed. Full serviceinstall on macOS encountered the existing Linux-required ticket-record test; the complete suite passed on actual Linux. Cross-compilation alone is not Linux execution evidence.

Actual isolated PostgreSQL checks passed focused machines (2.003s) and migrations (0.951s), full migrations (6.442s) and HTTP (15.992s). The full machines attempt exposed four synthetic fixture timestamp failures: host-created manifests preceded database-issued commands by approximately 20–42ms. Three test fixtures now derive manifest time from their command's issued time. Product time-order validation was unchanged. The affected tests and all resource-capacity tests then passed in 3.858s. The other cases passed during the full machines attempt; a clean full rerun is not claimed. Native machines/HTTP race tests and vet passed.

The initial full invocation also caught a new test calling a nonexistent `Store.Restart`; that test was corrected to the existing `Store.Start` cold-restart API before actual machines execution. Failed logs and diagnostics are retained beside the passing focused log in [the evidence directory](evidence/m1-resource-envelope/).

The disposable local PostgreSQL container and its private credential configuration were removed. All seven pre-existing local containers were preserved. No local database credentials are retained in the evidence.

## Actual Linux validation

The first actual Linux invocation used the delivery shell's restrictive umask077. Its negative `unsafe-directory` fixture requested mode0755 via Mkdir, which that umask reduced to0700; the test consequently failed because it had created a safe directory. Product code remained unchanged. The same full hostruntime suite passed under ordinary umask022 in 28.600s. Full localhelper (6.915s), serviceinstall (1.099s) and resourcepolicy (1.009s) race suites passed on Linux during the first invocation and were cached in the rerun. Both attempt logs are retained.

Node, control plane and CLI were built from the delivered product source. The pinned guest binary was reused only after all 15 recorded guest dependency/module hashes and its exact binary digest matched the prior provenance. This is explicit reuse, not a new guest build.

## First live attempt and correction

Run `32af8bed5792` at harness `31c3bbe` passed fresh qualification, envelope equality, the policy pin, all three over-capacity refusals and omitted/null pin preservation. It failed at the immediate post-restart executable check: systemd's Type=simple restart can return before the process executes the node binary. Cleanup passed and all 697 delivered source hashes matched. The corrected harness `67cbd12` waits at most 45 seconds for the exact approved replacement executable/process, still requiring changed PID and start identity. Tests cover transient pre-exec states and permanent mismatch timeout. All 69 fixture tests pass after the correction. Product code and binaries are unchanged.

Parent containers and normalized firewall state matched. All previously running parent services remained running; one unrelated `claude-sustained-f3389c0b.service` appeared during the interval. It was not changed by this task. Exact equality of the complete service set is therefore not claimed for this attempt.

## Second live attempt

Run `64c0c4b10cdd` at `67cbd12` failed in 27.051104 seconds after the replacement-node/heartbeat checks, when a fresh helper generation observation returned a non-200 response. The initial adapter discarded the response classification, so whether this was shared-slot contention or an actual generation failure cannot be proved from that receipt. Cleanup passed; all 697 hashes matched and current parent containers, services and firewall state were equal. A harness correction will retry only the explicit `503 smoke busy` response and retain sanitized response classification for all other failures. Actual generation-unavailable responses will not be accepted or retried as normal success.

## Final live acceptance

The third attempt used a fresh source directory, `/opt/agents-cloud-lab/resource-envelope-443c710305ed`. All 613 product/module files matched the first accepted build before reuse of exact-hash node/control-plane/CLI binaries. All 697 delivered source hashes matched before and after. The final 71 fixture tests and 11 memory tests passed natively and on actual Linux. Both earlier failed attempts remain recorded above; neither is treated as successful acceptance.

Fresh installer opt-in produced accepted helper evidence with host total 16770072576 bytes, tenant ceilings of 2 vCPU / 3072 MiB / 12288 MiB and a separate 1536 MiB qualification reserve. Node memory.max was 268435456, swap.max 0. The other six observed cgroup memory limits were unlimited; root controller files were absent as required. The policy allocated 2 GiB system, 256 MiB helper, 256 MiB node and 6 GiB runtime. Tenant plus qualification memory was counted once inside runtime.

The administrator pin `d8bbbe38faec7c1d7932b3548978fe7a099e2d10f1a1afed781271ca113ca2e5` persisted. Requests exceeding each CPU/memory/disk ceiling returned 409 without changing stored capacity; omitted and null pin replays retained the binding. An ordinary node restart replaced PID 33663 with 33863 while preserving enrolled identity, heartbeat progress, helper/gateway and generated configuration. Fresh generation stayed `b73f92155211301ea60d26a1c29ce5c8f0f08c73aed4f79c0d83b193ae5160c5`.

Two jailed Linux guests then passed their ordinary lifecycle, package/root/data persistence, peer preservation and cold-restart checks. With the retained peer stopped, the fixture increased only the owned node leaf memory.max by 4096 bytes through a retained descriptor. Fresh helper generation returned the exact unavailable response, and authenticated historical deletion completed with reservations released. The original limit was restored in finally; fresh generation again matched the baseline. This does not claim a separate live runtime-grant probe or immediate CP invalidation of unreported drift. Final installer replay preserved PID 33863 and unchanged configuration.

Current parent containers, services and normalized firewall state matched from 06:25:19Z to 06:31:57Z. VM network hash remained `0089d2352917067ff8f31a11587067c43876b29fdf379ff4dbfe4a816716b47c`. Owned node/helper units, installation configuration and node state were removed. PostgreSQL and local object storage remain active; DATA is root0700. The local PostgreSQL test fixture had already been removed with seven unrelated local containers preserved.

## Limits and next work

The envelope establishes observed compatibility and accounting, not exclusive host memory reservation, natural sizing, new CPU/disk enforcement or independently root-signed attestation. Fresh compressed-v2 remains disabled. Independent storage, full source-unavailable restore, import/mid-drain interruption and original M0–M7 gates remain open. The next substantive Linux MVP slice is the separate pinned desktop profile and authenticated view-only browser session from original plan §7 / M3-03; this acceptance does not qualify it.
