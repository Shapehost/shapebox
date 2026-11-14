# Implementation tracker

Current bounded local account recovery acceptance: [contract and runbook](local-account-recovery.md) documents accepted trusted local enabled-administrator recovery and authenticated self-service password change, with atomic all-session revocation and non-secret audit. Source/actual PostgreSQL and Linux checks passed; [validation ledger](reports/m1-local-account-recovery-2026-11-14.md) retains two failed browser fixtures. Corrected browser attempt 3 passed all ten self-service/operator recovery checks with one audit event per method and fixture schema/credential cleanup. Actual Linux CLI integration passed in 2.899s; outer container/configuration cleanup passed with all eight pre-existing containers unchanged. Final source80c1d59 has946 verified entries; M1-02 remains open for OIDC/general account gates. OIDC, signed release packaging and managed suspend/resume remain separate queued capabilities.

Current bounded local HTTPS preview acceptance: [report](reports/m3-private-preview-gateway-2026-11-14.md), run `service-split-21bf958c9fd1`, passed in 788.929105s with normal cleanup. All 20 initial and six cold browser checks passed, with independent guest marker verification, HTTP/WebSocket renewal and revocation, stale-route refusal, fresh access, relay/credential cleanup and exact host-file restoration. All 931 source entries matched; forwarding was 0, owned namespaces absent and services inactive. Final parent containers/services/firewall matched the original baseline; the unexplained intermediate extra-container/firewall interval remains retained. This qualifies local HTTPS lab behavior, not public DNS, broader M3-04, independent-host storage or full M0–M7.

Historical default-off preview authority/relay foundation: [report](reports/m3-private-preview-authority-2026-11-14.md), rebased `8ac5c2f` onto helper PR #100, implements bounded route/session/ticket/grant authority and exact paired node streams. Source reviews found no blockers; actual PostgreSQL machines8.817s/migrations28.346s, node1.024s, corrected fullbroker1.147s and vet passed; the initial empty broker selection is explicitly not qualification. All 911 source entries matched before docs edits. At that revision no HTTP preview ingress or browser origin was enabled. The current integration above adds opt-in source and bounded local browser acceptance; public deployment and full M3-04 remain open.

Historical bounded preview-helper acceptance: [report](reports/m3-private-preview-helper-2026-11-14.md), run `service-split-9be64ebe6d09`, passed in 409.377608s with normal cleanup. Signed initial/cold HTTP, port/epoch/start negatives, renewal/expiry, active Stop closure before lease expiry and peer preservation passed; 899 sources and actual parent/network matched. Heartbeat phase alignment supports the observed Stop boundary, not a latency guarantee. Two failed fixture attempts remain retained. At that helper-only checkpoint, gateway/origin/browser acceptance remained open. The current local HTTPS acceptance is recorded above; public deployment and full M3/M0–M7 remain open.

Merged PR #99 private-preview foundation: [design](private-preview-implementation.md) and [report](reports/m3-private-preview-foundation-2026-11-14.md), based on `5bf9409`, cover distinct grants, exact runtime/port identity and bounded guest loopback bridging. Reviewed `298b5e` and delivered comment-only `f8133b6` passed actual Linux race checks (contract1.015s/bridge1.285s/grants1.178s) and vet with 868 source entries. This disabled slice enables no listener/API/route; PR #98 has merged; the rebase preserves the tested Go core unchanged. The 868-entry inventory remains its historical validation snapshot, not a final-tree inventory. Separate registrable HTTPS origin, host-only cookie/POST bootstrap, attach authorization and actual HTTP/WebSocket browser acceptance remain required before delivery; public DNS and suspend/wake are separate gates.

Current bounded upload-integrity acceptance: [report](reports/m3-file-stream-integrity-2026-11-14.md), corrected run `service-split-eed1f280b89e` at `344f1a5`, passed in 533.249502s with normal cleanup. Wrong digest, truncation and missing terminal stayed unverified, denied Commit and completed exact Release with payload/destination absence. Valid capacity reuse, preserved control session, cold compatibility and absent accidental replay callback passed. All 872 sources and actual parent/network preservation matched. Attempt 1's harness-routing failure remains retained; gateway enforcement is not independent guest-parser proof, and broader M3/M0–M7 remain open.

Current bounded GET replay acceptance: [report](reports/m3-file-stream-replay-2026-11-14.md), run `service-split-a4254f0a3994`, passed in 533.747123s with normal cleanup. After 65536 interrupted bytes, source mutation did not alter the same 2 MiB spool or either of two full replays. Held-capacity denial, explicit Release, new capture of changed bytes and cold compatibility passed. All 867 source entries and current parent/network preservation matched. This is full spool replay, not byte-offset resume or atomic source capture; broader M3-02/M0–M7 remain open.

Current bounded natural-retention acceptance: [report](reports/m3-file-stream-retention-2026-11-14.md), run `service-split-e3ce80d9526f` at `82b796b`, passed in 2017.324796s with normal cleanup. The same 1 MiB spool remained after command expiry, then guest release removed it approximately 1.886s after the fifteen-minute retention boundary while the node remained paused. Exact receipt reconciliation, staging reuse and cold compatibility passed after resume. All 862 source entries, final parent/network preservation and observer removal passed. This qualifies the owned guest-spool case, not broader M4 retention/GC or full M0–M7.

Current bounded file-stream fault acceptance: [report](reports/m3-file-stream-faults-2026-11-14.md), run `service-split-cbac2a138f0a` at `bfe58be`, passed in 503.707467s with normal cleanup. Active issuer-session revocation after 4063232 bytes stopped the transfer in 2.932s; system Release, absent guest payload and preserved control session passed. Lost Commit reply recovered the exact receipt and guest hash. All 857 sources were reverified; forwarding 0, empty owned namespaces and actual before/after parent containers/services/firewall equality passed. Membership removal, broader faults/retention and full M3-02/M0–M7 remain open.

Current bounded browser file-transfer acceptance: [UI report](reports/m3-file-stream-ui-2026-11-14.md), run `service-split-1936fa4b0bbc` at product `7a7c245`, passed in 849.660475s with normal cleanup. Actual 64 MiB/zero transfers, verified explicit saves, cancellation, role/project denial, desktop/mobile and context teardown passed, followed by generation-2 hash persistence and old-generation refusal. Both independent guest hashes, relay/credential cleanup, 852 reverified sources and final parent/network preservation passed. Source validation includes 94 JavaScript tests, PostgreSQL checks (4.975s), six fixture tests and Linux recovery checks (1.046s). The first failed run and separate maintenance recovery remain retained. Console evidence distinguishes expected denials/inter-hold relay resets from unexpected JavaScript errors. Full M3-02 fault/retention and M0–M7 gates remain open.

Current bounded CLI file-stream acceptance: [run `service-split-005db5f2129f`](reports/m3-file-stream-transport-2026-11-14.md) passed in 470.973182s at product source `5cc9e14`, with normal cleanup, 843 reverified source hashes and final parent/network preservation. Actual 64 MiB/zero-byte transfers, same-machine/peer execution, replay/no-overwrite, role/project denials, partial and prepared cancellation, cold persistence and valid old-generation Prepare denial passed. Both earlier failures remain retained. Browser acceptance followed in the current bounded run above; full M3-02/M0–M7 completion is not claimed.

Historical file-stream foundation: [source validation report](reports/m3-file-stream-foundation-2026-11-14.md) records passing Linux/Darwin contract, framing, guest engine and grant checks. At that revision no listener or product transport was enabled. At that revision combined microVM acceptance was pending; the later bounded CLI pass below supersedes that transport gate. Browser acceptance followed in the current run; broader M3-02 gates remain open.

Current bounded desktop acceptance: [run `4443c0b7f898`](reports/m3-desktop-integration-2026-11-14.md) passed in 716.876261s at `e3edbf12679af30e91c8c35a5b0d3d84f45ac20d`. The separate pinned desktop image, authenticated noVNC control, gateway-enforced hostile-viewer refusal, renewal/revocation, cold-restart identity fencing and persistent home passed both browser receipts. Normal cleanup, released holds, 804 matching hashes and exact final parent/network preservation passed. Cold Firefox launch/rendering passed; successful cold web navigation is not claimed. Existing minimal images remain unchanged. Next: M3-02 bounded large-file streaming; full M0–M7 and independent-host/storage gates stay open.

Historical desktop authority foundation: [source and validation](reports/m3-desktop-authority-2026-11-14.md) at `083166c` implements mode/incarnation-bound sessions, authenticated discovery, one-use tickets, short desktop grants and bounded guest leases. Actual PostgreSQL, race, migration and build checks passed; at that revision no route or live desktop was enabled. Integration followed in the current passing run.

Historical desktop protocol foundation: [protocol core and acceptance contract](desktop-implementation.md) implemented at `483e62f`, with race, hostile-protocol, cancellation and bounded fuzz checks. At that revision no desktop route, image or live capability was enabled; integration followed in the current passing run. [Evidence](reports/m3-desktop-protocol-core-2026-11-14.md).

Verified increment: [resource-envelope acceptance](reports/m1-resource-envelope-2026-11-14.md) passed run `eaf9219c9536` at `5f34677` in 376.819748 seconds with 28 guest commands. Explicit fresh installation, helper resource evidence, all-three-dimension CP ceilings/pin preservation, restart-stable generation, observation refusal during owned-leaf drift, historical deletion, exact restoration and final replay passed. All 697 source hashes and current parent/network preservation checks matched; cleanup passed. [PR #87](https://github.com/ccycv/agents-cloud/pull/87) retains both failed harness attempts. Next: bounded Linux desktop capability; natural sizing, independent storage, v2 and original M0–M7 gates remain open.

Verified increment: [cancel-first OOM recovery and drain](reports/m4-publication-memory-cancellation-2026-11-14.md) passed run `2c5e2cd4644e` at `178f206` in 634.097389 seconds with 47 guest commands. Exact victim attribution, one automatic restart, immutable cancellation/drain acknowledgments, retained remote debt, durable known-key plan, one-object disposal/41-key absence and final replay passed. All 683 source hashes and current parent/VM-network state were preserved. [PR #86](https://github.com/ccycv/agents-cloud/pull/86) records this bounded case. Next: generation-bound host resource envelope and CP capacity ceilings; mid-drain/import, independent storage, natural-sizing and v2 gates remain open.

Verified increment: [publication OOM resume](reports/m4-publication-memory-resume-2026-11-14.md) passed `f3455a78c8b4` at `aadbccf` in 1181.551427 seconds, with 47 guest commands. Exact original-node counter/kernel attribution, one automatic restart, same publication journal and terminal acknowledgments, post-deletion reconstruction, 41-object disposal and final replay passed. All 681 source hashes and current parent/VM-network state were preserved. [PR #85](https://github.com/ccycv/agents-cloud/pull/85) records the evidence. Cancel-first qualification is recorded above; broader interruption cases, natural sizing, import, off-host and v2 gates remain open.

Fresh publication credential installation passed [run e8938537b9ec](reports/m1-publication-service-credentials-2026-11-14.md) at `b87c949`: 47 guest commands, protected fresh credentials, unchanged generated configuration, paired local restore, publication/reconstruction, 41-object cleanup and final replay. All 679 hashes and current parent/VM network state were preserved. [PR #84](https://github.com/ccycv/agents-cloud/pull/84) retains both earlier failed attempts separately. At PR #84, publication OOM resume/cancel/drain remained open; the bounded resume and cancel-first qualifications are recorded above. Independent/off-host gates remain open.

Baseline: [implementation plan](../firecracker-orchestrator-implementation-plan.md), 6 November 2026.

Tracker created: 6 November 2026.

Status: **M0–M4 have bounded work in progress; the original M0–M7 exit gates remain open.** Managed local publication/reconstruction passed in PR #70; the [live worker-crash qualifier](reports/m4-publication-worker-crash-2026-11-13.md) passed with reconstruction and cleanup. Dispatched cancellation/drain also passed local acceptance; [managed publication-backed restore](reports/m4-publication-managed-restore-2026-11-14.md) also passed local live acceptance at `f940396` (run `c61e0da5391d`, 583 matching hashes, cleanup and current parent preservation). [Import abort/drain](reports/m4-publication-import-abort-2026-11-14.md) passed live local acceptance at `6cdb67c` (run `4cb9df1b2f5f`, 600 matching hashes, cleanup and parent preservation). [Allocation-stage crash recovery](reports/m4-import-allocation-recovery-2026-11-14.md) passed focused tests, 24 guest-reset cases and installed-helper run `a056c964f1b3` at `2d8574c` (1961.561389 seconds, 604 matching hashes, cleanup and parent preservation). [Admission and prepared-receipt recovery](reports/m4-import-admission-recovery-2026-11-14.md) at `cc5360c` passed process tests and 38 guest-reset cases; affected builds/vet passed and 612 pre-live hashes match. Installed-helper run `b8c5d5b670c0` passed in 2555.331091 seconds with 65 guest commands, cleanup, 612 unchanged matching hashes and current parent preservation. [Snapshot recovery visibility](reports/m4-snapshot-recovery-view-2026-11-14.md) passed local PostgreSQL, CLI and real desktop/mobile checks, with final cleanup-corrected browser acceptance at `b3caa97` (driver/server exit 0, final 44 JavaScript tests, owned schema/container/configuration removed, seven local containers unchanged). All Go/product source remains unchanged from the passing `286cbce` PostgreSQL/build revision. No remote lab access or new runtime/off-host qualification occurred. [Opt-in compression foundation](reports/m4-compressed-local-storage-2026-11-14.md) passed source checks and actual mixed-codec local S3 contract run `186cf716dd6e847b8b2a683652ae7e2e`, with 21 matching source files, eight-key cleanup and current parent/network preservation. [Dispatch identity and shared transfer capacity](reports/m4-compressed-dispatch-foundation-2026-11-14.md) passed source, race and local PostgreSQL checks at `805083b`; fresh v2 work remains hard-denied. Node-process memory enforcement, compatibility evidence, managed v2 enablement and actual restore acceptance remain pending. [Fresh generation measurement](reports/m4-generation-measurement-2026-11-14.md) passed corrected run `cb29bf827c02` at `f3e12bc`: 65 commands, 1889.454839 seconds, 901 successful validations, 2.700768806 TiB logical reads, cleanup, 631 unchanged hashes and current parent/network preservation. Initial capture failure remains retained separately; this is a frozen v1 baseline. Efficient generation validation remains open. Local snapshot/fork and local storage contract traces passed; full M3/M4 and off-host acceptance remain open.

## Recent merged qualifications

- [Authenticated files](reports/m3-authenticated-guest-files-2026-11-13.md), PR #52, and [owned PTY transport](reports/m3-owned-guest-pty-2026-11-13.md), PR #54, passed their scoped actual acceptance. Larger file streaming and broader failure coverage remain open.
- [Terminal metadata](reports/m3-terminal-session-metadata-2026-11-13.md), [WebSocket relay](reports/m3-terminal-websocket-relay-2026-11-13.md) and [browser terminal](reports/m3-browser-terminal-2026-11-13.md), PRs #55–57, are merged. PR #57's browser pass and separate runtime recheck are distinct evidence, not one combined pass.
- [Terminal end-state and idle UX](reports/m3-terminal-end-state-2026-11-13.md), PR #58 (`8dff071`), passed combined run `182c6da4c02c`, including all 15 browser checks, natural-exit quota release and detached idle/exit handling. Browser absolute-lifetime coverage remains open.
- Separate [gateway](reports/m3-terminal-gateway-crash-2026-11-13.md), [node-relay](reports/m3-terminal-node-crash-2026-11-13.md) and [guest-agent](reports/m3-terminal-guest-crash-2026-11-13.md) qualifiers in PRs #59–61 passed. Gateway/node outcomes were exactly-once; they do not prove deterministic in-flight or terminal-mutation UNKNOWN recovery. Guest owner loss proved a fresh epoch and explicit new terminal, not arbitrary descendant cleanup.
- [Runtime ownership](reports/m2-runtime-recovery-ownership-2026-11-13.md), PR #62, and [explicit dead-owner recovery](reports/m2-dead-owner-recovery-2026-11-13.md), PR #63 (`a021acdb`), passed scoped actual checks. Recovery retains disks and never signals, adopts or automatically resurrects processes. Failed attempts remain in the reports.
- [Graceful shutdown](reports/m2-graceful-guest-shutdown-2026-11-13.md), PR #64 (`fe6a849`), passed corrected run `b273ea63c04b` with cleanup and 468 hashes: unforced exit 0, paired filesystem evidence and cold-start readback. Earlier forced-timeout failure is retained. This is filesystem clean-state evidence, not application consistency.

Prior product work: [local paired offline snapshots](reports/m4-local-paired-snapshots-2026-11-13.md), PR #65 on `codex/local-paired-snapshots`. Final run `80ec2c1870a1` at `42dbda5` passed in 635.491263 s with cleanup and 500 source hashes. Clean capture/replay, source divergence, restore reference exclusion, fresh OS/SSH identity before guest-agent startup, paired data restoration, source/peer preservation, stable fork cold-start identity, retained snapshot charge after source deletion, and final deletion/reservation release passed. Current parent containers/services/firewall were unchanged. Three earlier failed attempts are retained: owner-versus-qualification digest rejection, bounded package download timeout, and fleet-base-versus-qualification-lane digest rejection. This is local-ready acceptance, not off-host durability or full milestone closure.

Current storage work: [publication engine, S3 adapter and local fixture](reports/m4-snapshot-publication-engine-2026-11-13.md) passed focused race/vet checks and actual SeaweedFS contract tests at source `41e37cbc14ff87cd35973ec691abe18a2651ba0b`. The isolated VM has a bounded 2 GiB loopback-only store; interrupted upload/replay, checksum and conditional-create rejection, corruption/missing-object detection, restart persistence and cleanup passed. User selected local storage first; independent P0-11 storage remains pending. The [publication admission increment](reports/m4-publication-admission-2026-11-13.md) adds CP transfer references, separate remote/staging quota accounting and never-dispatched cancellation; source race/migration/regression validation passed at `6bb6bf8`. Helper references, managed publication/recovery and dispatched cancellation/drain are now implemented and locally qualified; independent-provider qualification remains open. No snapshot is marked remotely durable.

Current helper work: [persistent sealed export references and bounded reads](reports/m4-snapshot-export-helper-2026-11-13.md) passed source race/vet/build checks at `af9ece1`, with 533 matching hashes. Helper references fence source deletion and retain staging; scoped Unix binary reads connect to the publication engine in software tests. Control-plane dispatch and the managed upload worker now passed actual local run `5da53d8df206` with reconstruction and cleanup; see the [managed publication report](reports/m4-managed-snapshot-publication-2026-11-13.md). No off-host durability claim.

Latest evidence: [100 Linux checkpoint cycles and measured phases](reports/m0-idle-checkpoint-2026-11-06.md), [restricted networking](reports/m0-restricted-network-2026-11-06.md), [storage/clock](reports/m0-storage-clock-2026-11-06.md), and the [Android candidate pipeline and counted attempts](architecture/android-kernel-candidate.md). The nominated LAN host contains one isolated outer VM; no cloud resources were created. Original independent dedicated-host and Android cycle gates remain open.

Read [prerequisites](prerequisites.md) before beginning. Use the [qualification report template](lab-qualification-report-template.md) for M0 evidence. No infrastructure, compatibility, security or performance result is implied by a checkbox or an estimate.

## Tracking rules

Task states: `TODO`, `IN_PROGRESS`, `BLOCKED`, `IN_REVIEW`, `DONE`, `DEFERRED`. Tasks start `TODO`; current statuses are recorded below. Active M0 work is owned by the root integrator and assigned swarm workers; the progress coordinator tracks gates. Future milestone ownership is assigned when work starts. For a blocked item, record the missing dependency, next action and responsible person. A deferred task needs an accepted scope decision; deferral does not satisfy an exit gate.

Mark a task `DONE` only when its acceptance criteria have been demonstrated and linked below. Milestone completion requires every required task, the exit gate and review of the evidence. Record the exact tested/reviewed commit and runtime fingerprint. Documentation preparation is not runtime qualification. Changed code after review needs another review and affected checks. Do not turn illustrative commands from the plan into claimed working commands.

| Delivery group | Required milestones | Release meaning |
|---|---|---|
| Risk qualification | M0 | Evidence to proceed or revise the architecture |
| Useful Linux MVP | M1–M3, after M0 | Installable Linux management and browser access; no durable suspend claim |
| Internal alpha | M4–M6, after earlier gates | Durable disk recovery, qualified suspend/resume and Android product support |
| Multi-tenant beta | M7, after earlier gates | Reviewed isolation and recovery, measured capacity; public production still depends on findings |

### Explicit node memory policy — verified bounded increment

[Node memory-policy acceptance](reports/m1-node-memory-policy-2026-11-14.md) passed inventory-only run `c06a32ba3305` at `c6e8fd3`: fresh installation, completed replay, 256 MiB kernel/systemd limit, zero swap, refusal of changed kernel limits, same-process recovery, and cleanup. Actual Linux race tests/vet/builds passed; 658 source hashes and current parent state were unchanged. The [configuration guide](node-memory-policy.md) separates node enforcement from host reserve accounting. Runtime trust/capacity generation has source tests; clean runtime activation, OOM recovery, ancestor/helper capacity and generation-bound CP checks remain open. Fresh v2 remains disabled; no milestone exit gate closes.

### Fresh runtime installation — verified bounded increment

[Fresh runtime acceptance](reports/m1-fresh-runtime-install-2026-11-14.md) passed run `023fd5ff601e` at `903e109`: new ticket identity reservation, exact preinstalled runtime trust, two jailed Linux guests, package/root/data persistence across cold restart, peer preservation, deletion, final same-process installer replay and cleanup. No generated helper/node configuration was rewritten. Database migration/concurrency and Linux race tests passed; 664 source hashes and current parent/VM-network state were preserved. See the [installation procedure](runtime-installation.md). Memory-pressure recovery, ancestor/helper capacity, generation-bound CP checks and original exit gates remain open; compressed-v2 stays disabled.

### Controlled node OOM — verified bounded increment

[Node memory-pressure acceptance](reports/m1-node-memory-pressure-2026-11-14.md) passed run `b1f8c2cb6bad`: exact original-counter/kernel victim attribution, one automatic node restart, unchanged enrolled identity/configuration, continuing heartbeats, both guest processes/data preserved, subsequent cold restart/deletion and final installer replay. All 668 source hashes and current parent/VM-network state were preserved; cleanup passed. This forced SIGSTOP/protected-stress-child experiment does not prove natural worker sizing or publication journal recovery. At that increment, fresh publication credentials and OOM resume/cancel/drain remained open; subsequent bounded qualifications are recorded at the top of this tracker. Ancestor/helper capacity, CP evidence and original milestone gates remain open.

## Milestone dashboard

Estimates assume two experienced backend/infrastructure engineers, part-time frontend support, two dedicated test hosts and an isolated object store. They are not deadlines and should be re-estimated after M0.

| Milestone | Estimate | Depends on | Status | Owner | Exit evidence |
|---|---|---|---|---|---|
| M0: risky primitives | 1–2 weeks | Start-M0 prerequisites | IN_PROGRESS | Root integrator + swarm | [Linux100cycles](reports/m0-idle-checkpoint-2026-11-06.md), [network](reports/m0-restricted-network-2026-11-06.md), [storage/clock](reports/m0-storage-clock-2026-11-06.md), [Android boot/ADB/display](architecture/android-kernel-candidate.md); original exit gate open |
| M1: install/enrollment | 2–3 weeks | M0 gate and M1 prerequisites | IN_PROGRESS — bounded preparation | Root integrator + assigned swarm | PRs #22–25 verify challenge/automatic qualification, preflight binding and runtime reflink checks; [storage report](reports/m1-runtime-storage-2026-11-07.md). Artifact policy/Linux readiness and explicit recovery merged through PR #29; full M1 exit remains open |
| M2: Linux management | 2–3 weeks | M1 | IN_PROGRESS — bounded preparation | Root integrator + swarm | Automatic lifecycle, cold restart, running deletion, two restricted-network peers, browser/CLI and SSE passed scoped acceptance; general profiles and two-host exit gate remain open |
| M3: browser/persistence | 2–3 weeks | M2 | IN_PROGRESS — helper foundation | Root integrator + swarm | PR #44 helper and PR #45 authenticated execution merged; files/PTY/desktop exit gates remain open |
| M4: durable snapshots/forks | 2–3 weeks | M3 | IN_PROGRESS — bounded local acceptance | Root integrator + swarm | Local paired snapshots/forks and local S3 contract verified; source-unavailable second-host exit remains open |
| M5: suspend/resume | 3–4 weeks | M4 and qualified checkpoint primitives | Not started | Unassigned | Pending |
| M6: Android product support | 2–3 weeks | M5 and M0 Android qualification | Not started | Unassigned | Pending |
| M7: multi-tenant beta | 4–6 weeks | M1–M6 | Not started | Unassigned | Pending |

Conservative dependencies above define gate order. Bounded preparation can overlap once contracts are agreed; it must not bypass an earlier gate. Source estimates with overlap: Linux MVP 6–9 weeks, internal alpha 14–20 weeks, beta 24–32 weeks. No calendar commitment is set.

## M0 — Prove the risky primitives

Source: §§2, 7–11, 16–18. Prerequisites: P0-01–P0-08 to start; P0-09–P0-12 to complete.

| ID | Task and required acceptance evidence | Status |
|---|---|---|
| M0-01 | Inventory two dedicated test hosts; record CPU/features, microcode, kernel, KVM, cgroups, storage and network facts; identify whether they form a candidate homogeneous pool. | IN_PROGRESS |
| M0-02 | Create a reproducible lab harness with explicit setup, run, collect and cleanup steps; capture versions, digests and logs without secrets. Keep host changes explicit. | IN_PROGRESS |
| M0-03 | Pin candidate Firecracker and matching jailer; compare the Go SDK with the pinned API; record adapter choice and missing operations. | DONE |
| M0-04 | Boot Linux through jailer; verify UID/GID separation, protected socket, seccomp, cgroups, guest-agent/vsock handshake, block I/O, DNS, egress and cleanup. | IN_PROGRESS |
| M0-05 | Qualify raw root/data images on XFS reflink; measure clone/growth/headroom and full-copy behavior; prove independent writable clones and coordinated disk generations. | IN_PROGRESS |
| M0-06 | Build a pinned Android 14 x86_64 guest kernel/image; verify Binder/binderfs and image-specific memory/DMA requirements, ReDroid boot, ADB and software display. | DONE |
| M0-07 | Capture full RAM/device state plus all writable disks; verify I/O draining for the pinned release, atomic local commit, original runtime exit and matching-generation same-host restore. | IN_PROGRESS |
| M0-08 | Exercise vsock reset, guest clock correction, host-agent reconnect, session recovery and immutable memory backing-file retention. | IN_PROGRESS |
| M0-09 | Complete at least 100 Linux lifecycle cycles with persistent data/process assertions and no unexplained state loss; record every failure and rerun evidence after fixes. | IN_PROGRESS |
| M0-10 | Complete at least 100 Android lifecycle cycles including display, ADB, Binder, app state and clock assertions; investigate every unexplained failure. | TODO |
| M0-11 | Publish measured cold/cached boot, checkpoint/restore, CPU/RAM, disk growth and interactive-display baselines; record SDK decision and exact compatibility matrix. No inferred capacity/SLO promises. | IN_PROGRESS |
| M0-12 | Review the two-host lab report, limitations and open findings; decide proceed/revise for Linux, Android, storage and checkpoints independently; re-estimate delivery. | TODO |

M0-03 decision evidence: matching Firecracker/jailer1.16 pins, [typed API/SDK choice and omitted operations](architecture/firecracker-adapter.md), contract tests and live runtime evidence were delivered in [PR5](https://github.com/ccycv/agents-cloud/pull/5), merged at `fd1d648`. This closes the adapter-selection task; it does not claim a pinned-SDK benchmark or close runtime/snapshot qualification.

**Exit gate:** reproducible two-host lab, exact dependency matrix and benchmark report; at least 100 Linux and 100 Android cycles on representative hardware without unexplained state loss. Same-host resume is the initial requirement. Merely owning two hosts does not qualify cross-host RAM restore. Failed Android rendering/restore requires revising that profile before product implementation relies on it. This gate is regression evidence, not production reliability proof.

## M1 — Installable control plane and host enrollment

Source: §§3–5, 14–16.

| ID | Task and required acceptance evidence | Status |
|---|---|---|
| M1-01 | Establish Go modules/component boundaries, configuration validation, PostgreSQL migrations, durable operations and transactional outbox; distinguish desired/observed state. | IN_PROGRESS |
| M1-02 | Implement single-use bootstrap, initial authentication/recovery, OIDC integration and project authorization foundations; document role model and secret handling. | IN_PROGRESS — bounded local recovery/self-service password change accepted; OIDC and general account-management gates remain open |
| M1-03 | Produce signed release packaging, checksums, systemd/container installation and development Compose; embed dashboard assets and document upgrades/uninstall boundaries. | TODO |
| M1-04 | Implement preflight/plan/apply with journaled, idempotent changes; preserve unrelated firewall/SSH/network configuration; explicit device preparation only; enforce NeedsReboot. | IN_PROGRESS |
| M1-05 | Implement pool-scoped one-use enrollment, pinned CA trust, outbound mTLS, certificate rotation/revocation and constrained agent/helper socket with peer checks. | IN_PROGRESS |
| M1-06 | Implement node state/inventory, heartbeats, capabilities, journal rediscovery, host overview UI and isolated readiness smoke tests. | IN_PROGRESS |

**Exit gate:** enroll a clean supported host without manual follow-up; rerun the installer without damage; revoke a node; restart both sides and recover accurate inventory. Never format implicitly. Node readiness requires all mandatory smoke tests.

## M2 — Linux VM management

Source: §§5–8, 12, 15–17.

| ID | Task and required acceptance evidence | Status |
|---|---|---|
| M2-01 | Implement scheduler filters and transactional reservations, host-side capacity validation, no memory overcommit and checkpoint disk headroom. | IN_PROGRESS |
| M2-02 | Build digest-addressed Linux minimal/desktop templates and guest-agent protocol; verify immutable sources, separate writable root/data disks and /data placement. | IN_PROGRESS — [minimal Ubuntu acceptance](reports/m2-qualified-linux-base-2026-11-13.md); desktop pending |
| M2-03 | Implement create/start/stop/delete with idempotency, generation/assignment/command checks, durable operations, bounded cancellation and serial diagnostics. | IN_PROGRESS |
| M2-04 | Implement per-VM jailer/cgroups and namespace/TAP/NAT isolation, anti-spoofing, DNS policy, host/metadata denial and equivalent IPv6 enforcement or explicit disablement. | IN_PROGRESS |
| M2-05 | Deliver machines UI, CLI, API errors and durable SSE operation events; validate restart/replay, concurrent capacity claims, crash cleanup and two-host scheduling. | IN_PROGRESS |

M2-04 has bounded two-guest restricted-network evidence in the [concurrent runtime report](reports/m2-concurrent-networked-runtime-2026-11-11.md). Supported delegated-service validation and the full two-host milestone exit gate remain open; this status does not imply general production network qualification.

**Exit gate:** manage VMs on two hosts, enforce capacity and project isolation, safely retry interrupted creates, and remove runtime/network/storage resources without leaks.

## M3 — Browser access and persistent storage

Source: §§6, 8–9, 12, 14.

| ID | Task and required acceptance evidence | Status |
|---|---|---|
| M3-01 | Implement xterm.js and guest-owned persistent PTYs with resize, reconnect, exit status, bounded output/backpressure and connection limits. | IN_PROGRESS — guest/helper, WebSocket relay, xterm.js, end-state UX and scoped process-loss checks verified; broader failure and lifetime gates remain open |
| M3-02 | Implement guest-mediated bounded file streaming and persistent /data including documented container-layer placement; avoid host mounts of tenant disks. | IN_PROGRESS — bounded 64 MiB CLI and browser transfers, verified saves, cancellation, role/context boundaries and cold persistence passed; [PR #94](https://github.com/ccycv/agents-cloud/pull/94) records browser acceptance and merged [PR #95](https://github.com/ccycv/agents-cloud/pull/95) records active-session revocation/lost Commit reply recovery. Natural guest-spool retention in [PR #96](https://github.com/ccycv/agents-cloud/pull/96) passed run `e3ce80d9526f`; prepared GET replay after source mutation passed run `a4254f0a3994`; bounded gateway wrong-hash/truncation/missing-terminal cleanup passed `eed1f280b89e`; independent guest-parser, membership-removal, broader fault/retention and container-layer placement evidence remain open |
| M3-03 | Deliver Linux desktop/noVNC with gateway-enforced view-only mode and separate control/data transport resource pools. | IN_PROGRESS — bounded integrated desktop run `4443c0b7f898` passed initial/cold browser control, gateway viewer enforcement, persistence and normal cleanup; broader M3 exit gates remain open |
| M3-04 | Implement one-use generation-bound session tickets, attach-time authorization, origin/CSRF checks and active revocation; private previews on a separate registrable domain. | IN_PROGRESS — terminal tickets and bounded preview helper verified; local HTTPS preview browser/cold-restart/normal cleanup accepted in bounded scope; public DNS, broader revocation and full M3 remain open |
| M3-05 | Implement offline coordinated root/data disk snapshots and visible consistency/durability; prove software/files survive disconnect/reconnect and stop/start. | IN_PROGRESS — clean shutdown and persistence verified; bounded local paired capture/fork acceptance passed; wider consistency/durability gates remain open |

**Exit gate:** a user creates a machine, installs software, uses a desktop, reconnects and retains expected files after stop/start. Another project's user cannot attach or reuse a session ticket. No live disk consistency claims yet.

## M4 — Durable snapshots and forks

Source: §§8–9, 13–14.

| ID | Task and required acceptance evidence | Status |
|---|---|---|
| M4-01 | Implement immutable manifests and bounded sparse-aware/compressed uploads, integrity verification and manifest-last publication; mark durable only after every artifact verifies. | IN_PROGRESS — managed CP/node local publication and post-local-deletion reconstruction passed; live worker crash/restart also passed; opt-in compressed codec/engine/S3 contract passed; generation-validation performance, managed compression integration and off-host qualification remain open |
| M4-02 | Restore disk snapshots onto a second host with source unavailable; reject corruption/missing artifacts and recover interrupted uploads without publishing incomplete snapshots. | TODO |
| M4-03 | Implement disk-only cold-boot forks and first-boot platform identity reset; preserve documented app data and disclose copied credentials/Android identifiers; default same project. | IN_PROGRESS — same-project local fork and pinned identity reset verified; independent-host and broader fork gates remain open |
| M4-04 | Implement quotas, tombstones, grace periods, active runtime/transfer references and safe garbage collection; test concurrent delete/restore and multipart cleanup. | IN_PROGRESS — local reservation/reference and cleanup acceptance passed; publication admission/accounting, helper transfer release and managed local reconstruction passed; dispatched cancellation/drain and retained remote debt passed; product retention, remote GC and multipart cleanup remain open |
| M4-05 | Expose consistency/durability, retention and recovery actions in UI/CLI. Keep live snapshots gated on verified I/O drain, multi-disk consistency and cancellation/thaw recovery tests. | IN_PROGRESS — bounded manual-retention/recovery API, CLI and desktop/mobile view passed local seeded CP/API/CLI and final desktop/mobile acceptance at `b3caa97`; automatic retention, broader recovery and live-capture gates remain open |

**Exit gate:** recover a verified disk snapshot on a second host without the source; detect corruption; survive interrupted upload and concurrent delete/restore. Fork semantics and credential copying are accurately documented. Live snapshots remain disabled unless separately qualified.

## M5 — Suspend/resume

Source: §§6, 9–10, 13, 17.

| ID | Task and required acceptance evidence | Status |
|---|---|---|
| M5-01 | Implement serialized full-checkpoint transaction, local journal/fsync/atomic commit and matching disk-generation capture; verify original runtime exit before releasing RAM. | TODO |
| M5-02 | Implement exclusive, single-use restore with authenticated artifacts, compatible placement, writable disk clones and immutable memory references pinned for the runtime lifetime. | TODO |
| M5-03 | Implement guest recovery, clock/vsock/session reconnection, readiness stages and explicit incompatible/corrupt restore handling; cold-boot recovery is a separate action. | TODO |
| M5-04 | Implement idle policies, keepalive leases, maximum runtime, wake coalescing and capacity errors; explicitly user-suspended machines require explicit resume. | TODO |
| M5-05 | Inject failure before/after every checkpoint/restore step under disk/network activity; prove no state-generation mixing, duplicate runtimes or premature memory-file collection. | TODO |
| M5-06 | Demonstrate remote-durable suspend and fenced recovery on a qualified compatible second host; enforce incompatible-upgrade and suspended-resize restrictions. | TODO |

**Exit gate:** all M5 invariants pass, including sustained-I/O cycles, clear incompatible restore handling and fenced same-class host recovery. Ambiguous runtime ownership blocks recovery; database epochs alone are not fencing.

## M6 — Android product support

Source: §§8–12, 14, 17.

| ID | Task and required acceptance evidence | Status |
|---|---|---|
| M6-01 | Integrate pinned Android template capabilities and staged Linux/container/Android/ADB/display readiness into scheduling and UI. | TODO |
| M6-02 | Deliver scrcpy-in-desktop phone viewing, permissioned APK install/uninstall/launch, tap/swipe/type, screenshot, orientation and bounded logcat/ADB operations. | TODO |
| M6-03 | Verify snapshot/fork captures /data/android and every writable mount; disclose copied identifiers and app credentials separately from platform identity reset. | TODO |
| M6-04 | Validate representative Java/Kotlin and x86_64 native APK install, UI, persistence, fork and repeated resume; profile software graphics and concurrent sessions. | TODO |
| M6-05 | Verify no public ADB exposure, stronger permission for raw ADB, and clear ARM-only/Google-service limitations; promote only validated template versions. | TODO |

**Exit gate:** supported sample apps pass the full workflow; unsupported scenarios have clear limitations; no ADB endpoint is publicly reachable. Container privilege remains inside the tenant microVM.

## M7 — Multi-tenant beta hardening

Source: §§13–17.

| ID | Task and required acceptance evidence | Status |
|---|---|---|
| M7-01 | Restore metadata, artifacts and required encryption/identity keys into a separate installation; state and measure distinct recovery objectives. | TODO |
| M7-02 | Test host power loss, network partition, DB/object-store outage, cert/key rotation, drain and upgrade with suspended checkpoints; require verified fencing for ambiguous runtimes. | TODO |
| M7-03 | Review threat model; adversarially test object/stream authorization, replay/revocation, paths, resource exhaustion and hostile-guest IPv4/IPv6 isolation. | TODO |
| M7-04 | Deliver bounded metrics/logs/traces, redacted diagnostics, capacity/latency reports and a multi-day load/soak with storage pressure and snapshot concurrency. | TODO |
| M7-05 | Complete release signatures/digests/SBOMs, upstream notices/source publication, supported-version policy, vulnerability channel and install/upgrade/recovery/operator documentation. | TODO |
| M7-06 | Review all security/reliability findings and gate beta release on resolution of blockers; decide separately whether optional direct SSH gateway is needed. | TODO |

**Exit gate:** multi-day soak without unexplained leaks/state loss, repeatable disaster recovery, documented supported capacity and reviewed threat model. Public production readiness requires an additional assessment of findings; beta completion alone is not authorization to deploy.

## Cross-cutting validation coverage

| Source test family (§17) | Primary tasks/gates | Evidence required |
|---|---|---|
| State machine | M1-01, M2-03/05, M5-01/02/05 | Replay/generation/cancellation/concurrency results |
| Runtime | M0-04/07/08, M1-06, M2-05 | Boot, restart, rediscovery and cleanup assertions |
| Storage | M0-05, M3-05, M4-01–05 | Full disk, consistency, corruption, upload and GC race results |
| Checkpoint | M0-07–10, M5-01–06 | Failure-boundary results, reboot, fencing, compatibility and mapped-file lifetime |
| Networking/security | M2-04, M3-04, M7-03 | Hostile guest and cross-project negative tests |
| Android | M0-06/10, M6-01–05 | Readiness, APK/display/Binder/clock and persistence evidence |
| Operations | M1-04–06, M7-01/02 | Backup restore, outage, rotation and upgrade drill results |

Local unit/contract checks should be focused. KVM/kernel/fault tests run on dedicated Linux hosts. Do not substitute mocks for runtime evidence or add hosted workflows by default. For every verification run, record command, environment, commit, expected result, actual result and sanitized evidence location.

## Decisions and blockers

The twelve defaults in source §18 remain the working baseline, including Go/React, Firecracker+jailer, PostgreSQL/S3, Ubuntu x86_64 qualification, XFS raw disks, Linux/ReDroid, vsock/mTLS, xterm.js/noVNC/scrcpy, separate disks/checkpoints, qualified restore, fencing and self-hostable open-source core. Proposed defaults are not proof that a particular version works.

| ID | Decision or missing input | Needed by | State / impact |
|---|---|---|---|
| D-01 | Confirm lab owners, two hosts, access, test isolation and authorized changes | M0 start/completion | Partial: LAN host selected/inspected; shared-host scope and second target unresolved |
| D-02 | Exact host/runtime/image/toolchain pins and Go SDK adapter choice | M0 exit | Open; installed Firecracker 1.16.0 observed, not adopted; native OS differs from baseline |
| D-03 | Product name, Go module path, final CLI name and Apache-2.0 decision | M1 foundation/release | Open; `agents-cloud` is repository name, `vmctl` illustrative |
| D-04 | Authentication/RBAC, CA/key custody, TLS/DNS and preview domain choices | M1–M3 | Open; stage-specific prerequisites |
| D-05 | Supported object-store contract, encryption, retention and recovery objectives | M4/M7 | Open; qualify chosen provider |
| D-06 | Capacity limits, SLOs, compatible restore pools and delivery re-estimate | M0 exit; refine M5/M7 | Open; measurements required |

**Staged lab proposal:** nested Ubuntu 24.04 VMs on the LAN machine, or supported GCP/AWS instances, can support development before dedicated qualification. DigitalOcean requires a capability probe. Preserve the original M0 dedicated-host gate; do not treat two VMs as two independent physical hosts. See the linked options document for provider evidence and admission checks.

## Work and evidence log

Append a row when a task starts or changes state. Keep task-table status synchronized. Never record access-bearing artifact URLs or secrets.

| Date | Task / gate | Owner | State | Commit / PR | Validation and evidence | Blocker / next action |
|---|---|---|---|---|---|---|
| 2026-11-06 | Planning documentation | Documentation preparation | Prepared | See documentation PR | Source plan, tracker, prerequisites and report template created; runtime untested | Assign M0 owner and satisfy start gate |
| 2026-11-06 | M0-01 / P0-01–P0-12 assessment | Codex assessment; engineering owner unassigned | IN_PROGRESS | See assessment PR | Live LAN/staging/Colima inspection and official provider documentation; no VM boot or host mutation | Choose nested-local/cloud setup, pin artifacts and implement bounded harness |

## Latest setup progress

2026-11-06: Codex prepared `agents-cloud-m0-01` on the authorized LAN host. Nested KVM creation, XFS reflink and matching Firecracker/jailer integrity checks passed; existing container IDs/services/firewall rules preserved. [Setup evidence and remaining prerequisites](reports/m0-lab-provisioned-2026-11-06.md). M0-02/04 remain TODO until harness and jailed guest boot are implemented; M0-01 remains in progress because a second host is unresolved.

## First jailed boot progress

2026-11-06: Codex implemented the bounded harness and completed the first jailed Linux boot, followed by two successful final-revision runs and corrupt-digest rejection. [Report and preserved receipts](reports/m0-first-jailed-boot-2026-11-06.md). M0-02/04 remain in progress because the complete milestone acceptance extends beyond this networkless smoke. Parent applications and firewall rules passed preservation checks.

## Swarm build progress

2026-11-06: root integration, guest-protocol worker, VMM-adapter worker and progress coordinator assigned. [Execution queue](build-execution.md). Go unit/race/vet checks and actual jailed guest vsock readiness/exec passed on the shutdown-corrected revision; [evidence](reports/m0-guest-protocol-2026-11-06.md). M0-03 now in progress with typed adapter decision; live checkpoint validation is still pending. The build goal remains active through subsequent milestones.

## Milestone sign-off template

- Milestone and named reviewer:
- Exact commit(s), report and compatibility fingerprint:
- Required tasks and exit assertions verified:
- Commands/run IDs and observed results:
- Open findings, severity, owner and disposition:
- Decision: pass / fail / revise scope (with rationale):
- Next authorized scope and re-estimate:

No milestone is signed off as of this document's creation.

2026-11-06: First idle same-host Linux full checkpoint/restore passed in run `ck-9644b80b300d`: same boot UUID and both disk markers after source exit, fresh vsock connections and successful cleanup. [Scoped report](reports/m0-idle-checkpoint-2026-11-06.md). M0-05/07/08 move to in progress; active I/O/process state, faults/corruption, clock/session recovery, counted cycles and complete qualification remain open.

2026-11-06: Pinned Android-capable kernel candidate compiled and passed a separate Linux jailed boot/vsock/block smoke (`m0-f5d6208e55f44bcc`); [receipt](reports/evidence/m0-android/kernel-linux-smoke.json). M0-06 is in progress; ReDroid boot/Binder/display remain untested. Extended checkpoint process counter and eight corruption negatives passed in `ck-9f44a7b389a1`, without closing checkpoint qualification.

2026-11-06: Restricted guest networking passed public DNS/HTTP and counter-backed private/metadata/gateway denial tests in `m0-37a488a225df4c41`, after a preserved failed route-order attempt and fix. [Network report](reports/m0-restricted-network-2026-11-06.md). An explicit isolated-VM forwarding baseline preserves unrelated IPv4 defaults; no parent network change was authorized. The hundred-checkpoint-cycle run has started but has no completion result yet.

2026-11-06: Nested Linux checkpoint run `cycles-3757170da2f6` passed100/100cycles in280.657642seconds with no owned namespaces/cgroups/run directories remaining. [Measured phase percentiles and scope](reports/m0-idle-checkpoint-2026-11-06.md). M0-09/11 are in progress: initial nested cycle/baseline evidence is complete, while dedicated-host, broad workload/fault and Android/compatibility gates remain open.

2026-11-06: Offline reflink/full-copy independence and cold-boot guest clock skew/correction passed; [storage/clock report and receipts](reports/m0-storage-clock-2026-11-06.md). Relevant Go unit/race/vet checks passed. Post-restore clock/session behavior and broader storage growth/reclamation qualification remain open; M0-05/08 remain in progress.

2026-11-06: Post-restore guest clock correction passed in `ck-eb46ecbc9451` (−3601.346s to−0.381s at integer-second observation granularity), cleanup passed; [updated clock report](reports/m0-storage-clock-2026-11-06.md). The prior100-cycle suite retains its original binary identity. Rootfs candidate and pinned archive acquisition completed; systemd/Docker/import smoke is running and has no completion result yet.

2026-11-06: Revised nftables-capable kernel passed a separate Linux smoke; adb-enabled rootfs built. Android default phase verified Docker/data/runtime paths but image import reached its180-second limit; failure retained. [Current candidate evidence and next bounded attempt](architecture/android-kernel-candidate.md). Full Android boot/ADB/render result remains pending; M0-06 is not complete.

2026-11-06: Offline Android image cache preparation passed with exact image ID and Docker/data-path checks (`android-1a581a4278cd`,383.625s import,402.067s total,cleanup true). [Receipt](reports/evidence/m0-android/android-1a581a4278cd.json). The run did not request Android boot; the subsequent bounded cached runtime attempt is pending. M0-06 remains in progress.

2026-11-06: Cached Android reached boot_completed1, Binder and720×1280 display geometry, then failed the service-owned loopback ADB listener (`android-40a2d3535221`,cleanup passed). [Receipt](reports/evidence/m0-android/android-40a2d3535221.json). A PSI-enabled guest attempt with pressure/LMKD checks is underway; full ADB/render/input and snapshot/cycle acceptance remain open. M0-06 remains in progress.

2026-11-06: First full Android14 candidate passed boot_completed1, Binder/pressure/LMKD, loopback ADB and decoded720×1280 software screenshot in `android-7411828a221f` (141.431707s,cleanup true). [Receipt, rendered image and separate visual review](architecture/android-kernel-candidate.md). M0-06 first-profile acceptance is DONE; input interaction, persistent app state, Android checkpoint/100cycles and original dedicated-host milestone gates remain open.

2026-11-06: [PR6](https://github.com/ccycv/agents-cloud/pull/6) merged at `f16f4b437f4394e11e895a782c2e63662211d2b9` after review of final head `ffb87a4`. Current branch `feat/m1-durable-operations` pins Go1.27.3/pgx5.11.0 and integrates tested operation/outbox/migration foundation; [M1 report](reports/m1-operations-2026-11-06.md). Module tidy/gofmt and full Go1.27.3 unit/realPG/race/vet checks passed; final-source review and PR are pending. This bounded preparation does not close M0 or constitute a release.

2026-11-06: [PR7](https://github.com/ccycv/agents-cloud/pull/7) merged at `ab9b2ea` after final-source review and combined realPG/race/vet checks. M1-01 remains in progress: current `feat/m1-operation-transitions` adds durable state CAS/idempotency/atomic events and migration2; configuration/control-plane/auth/enrollment acceptance is not yet complete. [Current execution queue](build-execution.md).

2026-11-06: Operation transition CAS/idempotent immutable replay/atomic-event semantics and migration2 passed combined `go test -p 2 ./...`, `go test -p 2 -race -tags integration -count=1 ./...` and `go vet -tags integration ./...` on Go1.27.3/PG16.15; [report](reports/m1-operation-transitions-2026-11-06.md). Exact committed-source review and PR are pending. M1-01 remains in progress; no runtime fencing/API/enrollment completion is implied.

2026-11-06: [PR8](https://github.com/ccycv/agents-cloud/pull/8) merged as `0d56292` after no-blocker review of `3117d285d329bae7b035a95d8abebd689b266ad6` and passing combined checks. Current branch `feat/m0-android-input-persistence` adds input and application-data checks across an Android container restart; no live result yet, and this is separate from fullVM cold/RAM restore. Authentication/bootstrap design proceeds read-only for the next slice.

2026-11-06: First input/persistence attempt `android-3bb6909c2fc5` failed at Settings focus detection after 148.457508 seconds, cleanup passed; [receipt](reports/evidence/m0-android/android-3bb6909c2fc5.json). Boot/ADB/PNG checks passed, but input and persistence remain unproven. Android 14 focus parsing and per-attempt diagnostics are being corrected; no success is inferred from this failure.

2026-11-06: Android input/container-persistence run `android-e49327013fcb` passed in 219.67045 seconds, cleanup true: Settings→HOME/launcher focus, exact synced marker and setting retained after same-container restart, ADB/PNG/LMKD recovery. Stop reached its 30-second deadline and exit 137, so no graceful shutdown claim. [Scoped report and failed first attempt](reports/m0-android-input-persistence-2026-11-06.md). Root visual review found unsettled Settings/post-HOME frames despite correct focus assertions; automated pass is retained, visual input acceptance requires a render-settle fix/rerun. Full VM/RAM restore and 100 Android cycles remain open.

2026-11-06: Render-settle attempt `android-1fb8f4459f1f` failed before input on an eight-second post-boot command timeout, 202.521128 seconds total, cleanup passed. [Preserved report/receipt](reports/m0-android-input-persistence-2026-11-06.md). Command diagnostics and bounded readiness retry are being improved; visual input acceptance remains open.

2026-11-06: Final Android input/container-persistence run `android-27e65b204143` passed automated and settled visual acceptance in 266.48441 seconds, cleanup true. [Receipt, frame hashes and review](reports/m0-android-input-persistence-2026-11-06.md). Exact synced marker/setting survived same-container forced stop/restart (exit 137), not graceful shutdown or full VM/RAM restore. Prior visual/readiness failures remain preserved; full Android checkpoint/100 cycles still open. PR9 review next.

2026-11-06: [PR9](https://github.com/ccycv/agents-cloud/pull/9) merged as `6530da2` after final review of `c38e420cb53b5584ea49e3d8fa84602843f60320`. Current branch `feat/m1-browser-bootstrap-auth` integrates protected local bootstrap/config, auth/migration3 and HTTP/browser project-list foundation; x/crypto0.58.0 pinned. Tests and actual browser qualification are pending. M1-02 is in progress; OIDC/recovery/enrollment are not delivered.

2026-11-06: Integrated local-auth/bootstrap source passed Go 1.27.3/PG16.15 unit, full race/integration and vet after tidy/gofmt; [report](reports/m1-browser-bootstrap-auth-2026-11-06.md). Actual browser flow is pending against an isolated TLS lab service via local tunnel. M1-02 remains in progress; no full M1 or production claim.

2026-11-06: Actual TLS Chrome bootstrap/login/logout/session reload/project-list flow passed; existing session/project survived service PID restart, secure cookie assertions and 390×844 no-overflow check passed. [Sanitized hash-bound evidence and cleanup](reports/m1-browser-bootstrap-auth-2026-11-06.md). Temporary service/schema/credentials/tunnel removed. Subsequent favicon fix passed targeted HTTP race/vet. Final-source review/PR next; M1-02 broader OIDC/recovery/enrollment gates remain open.

2026-11-06: PR10 merged as `1a98829` after review of `f5724e4437f500843fc16039c0ea764fe4959bfa`. Current `feat/m1-node-enrollment` implements ticket/certificate/mTLS inventory/revocation foundation; no runtime result yet. M1-05/06 are in progress; nodes remain Validating until mandatory smoke, and rotation/installer/scheduler acceptance is not inferred. Ticket issuance exposes raw token only once; same-CSR redemption returns its exact certificate/node.

Enrollment increment: focused race/integration checks for enrollment/HTTP/node client/PKI/vmctl and full vet passed after a SQL correction. The real-process smoke harness passed syntax validation; actual lab enrollment/restart/revocation is pending. M1-05/06 remain in progress and no Ready/installer/scheduler claim is made.

2026-11-06: Real-process enrollment run `node-enrollment-794d126f39a4` passed in 0.708127 seconds with cleanup: exact CSR/cert replay, no-cert401, restart/persistedidentity sequence1→2, revoke403 and inventoryRevoked/unchangedsequence. [Report/setup](reports/m1-node-enrollment-2026-11-06.md). Focused race/integration+vet passed after preserved SQL42P08 failure. Final-source review/PR pending; M1-05/06 remain partial, no Ready/rotation/installer claim.

2026-11-06: [PR11](https://github.com/ccycv/agents-cloud/pull/11) merged as `870ea47` after exact review of `5b1ad7c` and source/hash verification. Current `codex/node-certificate-rotation` adds persisted pending identity, exact rotation replay, five-minute overlap and new-certificate acknowledgement retiring old identity. Runtime/tests pending; lost response beyond overlap fails closed for operator recovery. M1-05/06 and broader gates remain open.

2026-11-06: Node rotation actual-process run `node-rotation-42fafe7a98c0` passed in 1.967409 seconds, cleanup true: changed identity keys/certificate with stable node, old-cert denial after acknowledgement, daemon outage/reconnect to sequence 5 and revoke403 without inventory update. [Tests, corrected response-body finding and receipt](reports/m1-node-certificate-rotation-2026-11-06.md). Final review/PR12 next; M1-05/06 broader installer/Ready/recovery gates remain open.

2026-11-06: [PR12](https://github.com/ccycv/agents-cloud/pull/12) merged `f1315c6`, reviewed `77507443d8bccb9fb458810a08bec4552765a382` with no blockers/hash verification. Current `codex/node-installer-preflight` adds generic Ubuntu24.04 read-only observations, config and durable plan; M1-04 IN_PROGRESS. No apply or Ready claim; actual read-only lab evidence pending and apply follows separately.

2026-11-06: Actual installer-preflight run `installer-preflight-74223663279f` passed in0.931391seconds with cleanup, protected plan/no-overwrite and specific artifact-digest negative; scoped host state preserved. [Report/setup](reports/m1-installer-preflight-2026-11-06.md). Focused race/vet and read-only-XFS rejection fix passed. No apply/reflink/Ready claim; M1-04 remains in progress, final review/PR13 next.

2026-11-06: [PR13](https://github.com/ccycv/agents-cloud/pull/13) merged `a08e7da`, reviewed `68813906de14c6dcd6921d4646242fdafe9fc666` with no blockers/hash verification. Active `codex/node-installer-apply` targets inventory agent only: concrete plan-v2, file journal, fixed systemd and enrollment-aware startup. No Firecracker install, host network/storage/package mutation or Ready claim; M1-04 remains partial and live apply validation pending.

2026-11-06: Actual inventory-agent apply `installer-apply-715655bcc353` passed in2.360598seconds, cleanup true; repeatapply PID unchanged, enablefalse preserved, restart retained key/cert/node and sequence1→2, revoke403 unchangedinventory. [Report/setup](reports/m1-installer-apply-2026-11-06.md). Focusedrace/vet passed; no privilegedruntimehelper/Ready/Firecracker/package/network/storage install claim. M1-04 remains partial; review/PR pending.

2026-11-06: [PR14](https://github.com/ccycv/agents-cloud/pull/14) merged `34b176a`, reviewed `203e84a720d7a5a60eddc4f5721245e8cfacf257` with no blockers/hash verification. Current `codex/node-overview-ui` adds administrator node inventory/manual refresh/one-time ticket/revoke controls and permission/CSRF negatives. Actual browser result pending; M1-06 and Ready/runtimehelper/original M0 gates remain open.

2026-11-06: Administrator node overview TLS browser flow passed ticket issue/replay/secret clearing, actual enrollment/revoke/mTLS403, viewer and demoted-admin denial, safe text rendering and390×844 layout. [Report/receipt](reports/m1-node-overview-2026-11-06.md). Five Node tests and HTTP PG race/vet passed after async-generation fix; final message-only revision boundary preserved. Cleanup verified; review/PR15 pending, no helper/Ready completion.

2026-11-06: [PR15](https://github.com/ccycv/agents-cloud/pull/15) merged `854bbc6`, reviewed `7b172e1ea641dfd3bab4cf4ff77a78946a38d988` with no blockers/source/module/image verification. Current `codex/local-helper-boundary` adds protected Unix socket/peer identity and fixed read-only preflight probe with actual UID negatives planned. No VM operation/Ready claim; existing root inventory service unchanged and unprivileged service integration remains future work.

2026-11-06: Local helper actual UID verification passed `local-helper-ce666929106d` in 0.154661 seconds with cleanup. [Report](reports/m1-local-helper-2026-11-06.md) retains two harness failures and binds final source/binary/harness hashes. Exact UID enforcement, root-server verification before HTTP, fixed request and socket cleanup passed; focused race/vet passed. M1-05 remains IN_PROGRESS: helper service integration, privileged runtime operations and Ready qualification remain open. PR #16 review pending.

2026-11-06: [PR #16](https://github.com/ccycv/agents-cloud/pull/16) merged `6a2ae8d`, exact reviewed `165690b180299424b58b2eb5c791221ab91ecb29`, no blockers; 92 source hashes, two module hashes and harness verified. Current `codex/helper-linux-smoke` adds optional trusted-profile no-NIC Linux smoke, durable intent/completed replay and bounded owned runtime cleanup. Actual test evidence pending; no Ready or M0 gate closure.

2026-11-06: First helper Linux smoke `helper-linux-81a67cc3635d` reported a real jailed boot/block/isolation pass and exact receipt replay in 2.266780 seconds with cleanup. [Provisional report](reports/m1-helper-linux-smoke-2026-11-06.md) retains the prelaunch artifact-ownership failure and explicitly separates pending shutdown-fix/restart validation. M1 remains IN_PROGRESS; no Ready, networking or full runtime qualification claim.

2026-11-06: Final helper Linux smoke `helper-linux-0f5887b053e8` passed in 2.829733 seconds with verified cleanup, actual guest/block/isolation checks, exact replay, active shutdown cancellation with durable failed receipt, failed replay after restart and unfinished-intent blocking after restart. [Report and three receipts](reports/m1-helper-linux-smoke-2026-11-06.md). Focused race/vet passed after shutdown review fix. Review/merge pending; M1 remains partial, no Ready/networking/full M0 qualification.

2026-11-06: [PR #17](https://github.com/ccycv/agents-cloud/pull/17) merged `88684a4`, exact reviewed `10bf5ebbce20cc1f3b5abc83a4d2f42af272cca0`; 96 source/module hashes match live evidence. Current `codex/node-service-split` implements fresh-only journaled two-unit separation with preprovisioned unprivileged identity and protected systemd credentials. Service runtime verification pending; M1 and Ready gates remain open.

2026-11-07: Fresh split-service run `service-split-2068aa371253` passed in 1.721741 seconds with cleanup: UID61002/no-capability agent, root helper, exact socket peer checks, protected systemd credentials, DATA0700, repeat-apply PID preservation, restart identity/sequence persistence and revoke403. [Report and retained attempts](reports/m1-service-split-2026-11-07.md). Focused race/vet passed after account-output, startup timing and journal integrity fixes. M1-04/05/06 remain partial; Ready and original M0 gates remain open.

2026-11-07: PR #18 merged as `d53aa27`, reviewed exact head `441330fa58f4365d037c0cec7cefacc5e2a22cb2`. Managed-service smoke `service-split-de101d2a2b84` passed in 4.292164 seconds with cleanup: real jailed boot, exact replay, systemd helper stop during launch, durable failed receipt and replay after restart. [Report/evidence](reports/m1-managed-helper-smoke-2026-11-07.md). Minimal environment supplied to unprivileged test clients; parent 8/55/nft baseline preserved. No Ready or full milestone completion.

2026-11-07: PR #19 merged `611b5a9`. Managed-helper restricted-network run `service-split-06a1b5cc045f` passed in 11.054126 seconds: DNS/HTTP/TCP443, counter-backed private/metadata/host/port/IP-spoof/MAC-spoof/IPv6 denial, exact replay, stop/restart cleanup and lab network preservation. [Report and evidence](reports/m1-helper-network-2026-11-07.md). Focused race/vet passed; 121 tested-source hashes match. Parent containers/firewall preserved; rtkit-daemon stopped cleanly, cause unknown, 54/55 baseline services running. No parent mutation or full preservation claim. M1 remains IN_PROGRESS, readiness/resource/reconciliation and original M0 gates open.

2026-11-07: PR #20 merged `773a8dc`, reviewed `51bbfee622ca2410ae7d7c34816f7c3387433a76`. Version-2 host-generation-bound helper smoke passed `service-split-325fa9a8ecb7` in 11.044107 seconds with effective cgroup limits, replay/restart and cleanup. [Report/tests/source bindings](reports/m1-host-generation-2026-11-07.md). Stale/legacy operation replay requires a new test; malformed journals fail closed. Parent 8 containers/firewall unchanged; previous rtkit discrepancy persists. M1-06 remains partial: control-plane challenge/expiry, mandatory readiness orchestration and runtime reconciliation are not implemented. Full objective remains active.

2026-11-07: PR #21 merged `5d65d7b`. Migration-6 control-plane challenge/acceptance and effective qualification expiry passed real PostgreSQL race tests and installed-service run `service-split-e1768cd38aac` (19.965044 seconds, cleanup true). Fresh challenged jailed boot, exact result replay after server restart and A→B→A epoch invalidation passed. [Report/source bindings](reports/m1-control-plane-qualification-2026-11-07.md). Inventory exposes scoped `linux_smoke_current`; nodes remain Validating. Automatic node qualification, complete preflight/policy binding, Ready and runtime reconciliation remain open; M1-06 remains IN_PROGRESS.

2026-11-07: PR #22 merged `efc36c3`. Automatic node-agent qualification run `service-split-b0437124e13e` passed (19.785617 seconds, cleanup true): explicit plan opt-in, fresh helper generation, challenged jailed smoke, durable acceptance and unchanged qualification across restart. Lost-response/restart and fail-closed expiry tests passed. [Report and 140 source hashes](reports/m1-automatic-qualification-2026-11-07.md). M1-06 remains partial; full policy-bound Ready, recovery/retention and runtime reconciliation remain open. Parent containers/firewall unchanged; previous rtkit discrepancy persists.

2026-11-07: PR #23 merged `0e03ac9`. Qualification now binds stable preflight configuration/platform/storage identity and requires fresh successful observations before execution and after cleanup. Automatic lab run `service-split-baa63eee6496` passed in 19.756743 seconds with cleanup; focused race/PG/vet and historical-upgrade tests passed. [Report and source hashes](reports/m1-preflight-binding-2026-11-07.md). Old unbound receipts remain history and no longer count as current qualification. Reflink, approved policy, Ready/recovery/runtime reconciliation and original M0 gates remain open.

2026-11-07: PR #24 merged `385f301`. Product helper now verifies runtime workspace on the qualified XFS mount, probes reflink/write independence, clones actual guest root/data disks and rechecks source-template pins after guest exit. Final automatic run `service-split-9c8d4023b8dd` passed in 20.10197 seconds with cleanup; focused race/PG/vet passed and 145 source hashes match. [Report](reports/m1-runtime-storage-2026-11-07.md). No Ready or broad storage/crash qualification claim; approved policy, recovery, runtime reconciliation and original M0 gates remain open.

## Current readiness-policy increment — verified, review pending, 7 November 2026

Merged [PR #22](https://github.com/ccycv/agents-cloud/pull/22) (`efc36c3`), [#23](https://github.com/ccycv/agents-cloud/pull/23) (`0e03ac9`), [#24](https://github.com/ccycv/agents-cloud/pull/24) (`385f301`) and [#25](https://github.com/ccycv/agents-cloud/pull/25) provide [challenge acceptance](reports/m1-control-plane-qualification-2026-11-07.md), [automatic qualification](reports/m1-automatic-qualification-2026-11-07.md), [fresh preflight binding](reports/m1-preflight-binding-2026-11-07.md) and [runtime reflink/source-image evidence](reports/m1-runtime-storage-2026-11-07.md). Their scoped evidence does not grant the new policy-controlled Ready transition.

Final source-bound run `service-split-9346a9e7b64e` passed with cleanup and 151 matching hashes. [Linux-only readiness report](reports/m1-node-readiness-policy-2026-11-07.md) records the verified policy boundary. Final HTTP/migrations race tests passed in 2.962/5.183 seconds; other focused race suites, vet and six UI tests passed. Review and merge remain pending. The first live attempt `b43b99ab0790` remains historical: its harness expected HTTP 401 but origin rejection returned 403; cleanup passed. The 08:08:31Z parent comparison retained eight baseline containers and normalized firewall rules with the existing 54/55 rtkit discrepancy.

M1-06 remains IN_PROGRESS. Scheduler admission/reconciliation, qualification recovery/retention, complete installation/upgrade/recovery, packaging and authentication gaps remain. Original M0 independent-host/off-host, Android full-VM cycles and active-I/O gates and M2–M7 product gates remain open. The latest parent reports retain the rtkit discrepancy (54/55 baseline services); they do not claim every parent service is running.

2026-11-07: [PR #26](https://github.com/ccycv/agents-cloud/pull/26) merged `00f36904e0fd6ac728ba86c6b35ad112483be412`. Next increment is exact-ID read-only helper journal lookup and `node-agent smoke-inspect`, with no launch/reset/retirement. [Recovery contract](architecture/qualification-recovery.md) requires future control-plane CAS, immutable client history and serialized ambiguity handling before safe mutation. M1 remains IN_PROGRESS; lookup verification pending and broad M0–M7 gates remain open.

2026-11-07: Read-only journal inspection `service-split-4adad537b079` passed with cleanup and 156 source hashes. [Report](reports/m1-journal-inspection-2026-11-07.md). Exact-ID history retrieval after artifact drift/helper restart, blocked new launch and unchanged journal verified. API missing history returns 200/found=false; malformed journal returns 409; scope linux_smoke_history/ready=false, no reset. Focused race/vet passed. Parent 08:14:09Z eight containers/firewall preserved; existing rtkit discrepancy 54/55 persists. PR/review pending; full recovery and M0–M7 gates remain open.

2026-11-07: [PR #27](https://github.com/ccycv/agents-cloud/pull/27) merged `7fd7ea0fec92a7ea0890915cc4f6018b5eec7f8d`. Active explicit recovery adds status by request key, historical retirement CAS, immutable archive before clearing client progress and daemon-stopped `qualification-recover` under existing credentials/sandbox. [Contract](architecture/qualification-recovery.md). Missing/unfinished started helper work blocks; recovery never launches a guest. Tests and live evidence pending; broad M0–M7 gates remain open.

2026-11-07: Final explicit recovery run `service-split-5505895f4a3a` passed with cleanup and 162 matching source hashes. [Report](reports/m1-qualification-recovery-2026-11-07.md) records lost local receipt/acceptance recovery, exact archival, retired late-acceptance HTTP 409 and subsequent fresh-key/operation automatic qualification. Earlier `548f406b16c9` pass predates final save-retry fixes and remains separate. Final focused race/vet passed; parent 08:21:24Z eight containers/firewall preserved, 54/55 rtkit discrepancy unchanged. Review/merge pending; missing-started-operation tombstones, retention/fenced reconciliation and broad milestones remain open.

2026-11-07: [PR #28](https://github.com/ccycv/agents-cloud/pull/28) merged `3d9c173c03712ab58ab59ef55f0b6c755047fbba`. Active missing-operation fence increment adds durable `.fence.json` under the helper workspace lock, missing-only/residue-checked creation and delayed launch denial. Client proof is persisted before retirement; accepted-with-missing contradiction blocks. [Failure contract](architecture/qualification-recovery.md). Tests/runtime pending; no fence success or broad milestone closure claimed.

2026-11-07: Missing-operation fence final run `service-split-c4390aa3e763` passed cleanup and 167 hashes. [Report](reports/m1-qualification-fencing-2026-11-07.md). Focused race/vet passed; initial `08a543a8f5a0` and diagnostic `636bd79485b5` retained harness wrong-socket failures with cleanup, corrected on the same product source. Parent 08:29:03Z eight containers/firewall preserved, existing 54/55 rtkit discrepancy. Review/merge pending. Known missing-operation fencing is verified; unknown control-plane keys, uncertain runtimes and retention remain open. Next: M2 transactional VM admission/capacity and fenced general runtime lifecycle, without closing M0/M1 prerequisites.

2026-11-07: [PR #29](https://github.com/ccycv/agents-cloud/pull/29) merged `0ae1c39806ab971a261271d16cb3c461ec77c990`. Active [M2 admission](architecture/vm-admission.md) implements declared budgets/project quotas, immutable exact-policy templates and atomic machine/assignment/reservation/operation/outbox. Desired running/observed pending only; no dispatcher or runtime launch. Capacity declarations are not physical certification; host rechecks and verified-cleanup release remain required. Tests/live acceptance pending; original milestone gates remain open.

2026-11-07: Admission quota now requires exactly one allowed pool. Wrong-template-pool admission is `ErrUnauthorized`; changing pool with outstanding reservations is `ErrConflict`. Initial `33d7c7571089` run passed with cleanup before this boundary fix; final tests/live evidence pending. [Design](architecture/vm-admission.md). No running-VM or completed-admission claim.

2026-11-07: Final M2 admission `service-split-e31048288c15` passed cleanup and 174 matching hashes. [Report](reports/m2-machine-admission-2026-11-07.md). Two observed-pending machines, exact replay, third no_capacity, budget-lower/maintenance/revoked-policy/CSRF negatives passed. Race machines15.676 s/HTTP3.701 s/migrations11.869 s passed; unchanged operations earlier6.161 s and final vet passed. Initial33d7c7571089 remains pre-explicit-pool-boundary evidence. Parent08:38:37Z eight containers/firewall preserved,54/55 rtkit discrepancy persists. Review/merge pending; no dispatch/tenant boot. Next immutable command delivery and persistent Linux lifecycle/reconciliation; M2 partial and prerequisite gates open.

2026-11-07: [PR #30](https://github.com/ccycv/agents-cloud/pull/30) merged `3f5210c`, reviewed `5e425a7`. Current [command-delivery increment](architecture/command-delivery.md) adds shared immutable envelope, current-authority mTLS, historical ACK and explicit receive-command with protected 1,024-entry inbox before ACK. [Report pending](reports/m2-command-delivery-2026-11-07.md). No execution/tenant boot; final tests/live evidence pending. Parent08:44:53Z eight containers/firewall preserved, existing54/55 rtkit discrepancy plus uuidd/separate Askio validation service observed; no parent changes.

2026-11-07: Command delivery initial live `service-split-37aeca0a743b` passed with cleanup; [interim report](reports/m2-command-delivery-2026-11-07.md) retains initial race timings and corrected migrations fixture assertion. Review found inbox-directory parent fsync could be skipped on retry after interrupted mkdir; fix/regression tests and final live evidence pending. Initial evidence is pre-fix, no final acceptance or execution claim.

2026-11-07: Final command delivery `service-split-9b2961ce0430` passed with cleanup after parent-fsync retry fix. [Report](reports/m2-command-delivery-2026-11-07.md) preserves pre-fix37aeca0a743b and test revision boundaries. Final nodeclient3.435 s/cmd1.012 s race+vet passed; unchanged machines/HTTP/corrected migrations results retained. All 183 final source hashes match the tested VM files and local working tree. Parent08:51:20.333125Z eight containers/firewall preserved,54/55 rtkit discrepancy and additional uuidd/Askio validationservice observed. Verified pending exact-commit review/PR; no execution, full goal open.

2026-11-07: [PR #31](https://github.com/ccycv/agents-cloud/pull/31) merged `f2c5fd8d1844e5c290b262f50e0d7abf09657312`, reviewed `f74543d9a256b79e15eeda9d4e3ed1f726d7281f`;183 hashes matched VM/local. Active [persistent Linux lifecycle contract](architecture/persistent-linux-runtime.md) requires fresh trusted execution authorization, local capacity checks, service-owned process lifetime, retained disks and no PID adoption. Implementation/live acceptance pending; full milestones remain open.

2026-11-07: Final persistent runtime `service-split-c07c74805135` passed cleanup and196 VM/local hashes. [Report](reports/m2-persistent-linux-runtime-2026-11-07.md) records disconnect after durable intent, continued boot, same-child replay, stop/disk-write retention via offline debugfs, terminal no-relaunch and graceful second-guest shutdown/history after restart. Initial94ceb8c45555 remains pre-Stop-hardening/disconnect-fixture evidence. Final race/vet and unchanged grant/config/machines/HTTP suites passed; CP build passed. Parent09:05:41.143230Z eight/firewall preserved,54/55 rtkit discrepancy unchanged. M2-03 IN_PROGRESS: fixed no-NIC profile only, CP pending/reservations held, no new-generation restart/delete. Next controller lifecycle reconciliation; exact-commit review/PR pending.

2026-11-07: [PR #32](https://github.com/ccycv/agents-cloud/pull/32) merged `d0b07244edae38b3978f934dd717ee5e9bd32b80`, reviewed `44513466459feaa8e85cd1b56d5b76a182613ac8`. Active [runtime reconciliation](architecture/runtime-reconciliation.md) binds actual helper status to immutable commands, durable node reports and monotonic control-plane state with atomic operation/events. Historical startup cannot prove current liveness or revive stopped state. Reservations remain held until verified delete. Implementation/tests/live evidence pending; M2-03 and broader gates remain open.

2026-11-11: Final reconciliation `service-split-eb9c81f5efd9` passed cleanup and205 matching VM/local hashes; fresh race/vet passed. [Report](reports/m2-runtime-reconciliation-2026-11-07.md) retains historical and failed reboot-prerequisite attempts. Finalreview/PRpending. Parent07:44:44Z comparison differs fromNov6:5/8baselinecontainers,52/55services,firewallchanged. No historical-preservation or causal claim; root onlystartedexistingVM andmutatedguest, no parentapp/firewallwrites. FullM0–M7goal remains open.

2026-11-11: [PR #33](https://github.com/ccycv/agents-cloud/pull/33) merged `1ac16cb`, reviewed `6669943`. Active [deletion draft](architecture/machine-deletion.md) separates delete operations/grants from start, requires root stopped proof and permanent tombstone, and releases reservations only on authenticated exact deletion proof. Unknown runtime blocks; journals remain retained without GC. Implementation/verification pending; full goal remains open.

2026-11-11: Deletion remains IN_PROGRESS. Initial VM race tests passed machines32.119 s/migrations17.835 s/localhelper6.282 s/hostruntime4.139 s/HTTP4.483 s/operations7.014 s and vet. [Pending report](reports/m2-machine-deletion-2026-11-11.md). Final nodeclient/new helper tests and live --machine-deletion proof remain pending. Explicit stopped-only, no automatic dispatch, fixed one-active/no-NIC, exact completion before resource release, no GC; no completion claim.

2026-11-11: Final deletion `service-split-7bda116df70b` passed cleanup and217 exact source hashes. [Report](reports/m2-machine-deletion-2026-11-11.md) records both deleted machines, exact/lost-ACK restart replay, old-start denial, new admission capacity reuse and finalfull/affectedrace+vet. CPUdelegation and typed-jailer-allowlist failures retained separately. Immediate parentbefore/after containers/services/firewall unchanged; pre-existing Nov6baseline drift not restored or attributed. Review/PR pending; M2 remains partial, stopped-only/fixed/noNIC/noGC limits apply.

2026-11-11 current-status reconciliation: read-only GitHub check confirms PRs #26–34 merged. [PR #34](https://github.com/ccycv/agents-cloud/pull/34) merge `1b46c1efe2efb0977a915b9f72caa5c97a9e6fd3`, reviewed `f57deeab2a8f246c46ade12147d4ea7f5aef7b4e`. Earlier log entries saying review/PR pending are historical, not current status. Next automatic desired-state create/stop/delete, then generation-bound cold restart preserving disks; no milestone closure.

2026-11-11: [Automatic lifecycle controller](architecture/lifecycle-controller.md) is IN_PROGRESS: opt-in current-mTLS polling, bounded32 round-robin, signed create/stop and existing delete path with durable exact proofs. Initial helper/host/HTTP/operations tests passed; machines wrong-proof and migration-ledger expected13 failures being fixed. [Report pending](reports/m2-lifecycle-controller-2026-11-11.md). Stop frees process RAM but keeps compute/disk reservations; stop release and cold restart/new generation remain open. No final acceptance claim.

2026-11-11: Automatic lifecycle final `service-split-a8d4b5f05557` passed cleanup and228 matching hashes. [Report](reports/m2-lifecycle-controller-2026-11-11.md) records automatic running/stopped/deleted, same-child node restart/new heartbeats, lost stop ACK recovery and final affectedrace/vet/4builds after stop-outbox ordering fix. Earlier125402677c8b pass retained separately. Parent containers/firewall unchanged, no services stopped, fwupd started without attributed cause. Review/PR pending; stop reservations retained and cold restart/open broad gates unchanged.

2026-11-11: [PR #35](https://github.com/ccycv/agents-cloud/pull/35) merged `5e3c358a3dbf33b09955e8075b51c280e6160372`, reviewed `64992732292685106ea52e06b62a2e6b7145327c`. [Cold restart/accounting acceptance](architecture/cold-restart.md) follows source-plan Stop semantics: release compute only after exact stopped proof, retain disks/headroom, reserve compute before a new generation cold boot from retained disks. Planning/verification pending; full milestone gates remain open.

2026-11-11: Cold restart remains IN_PROGRESS. Initial VM race machines40.870 s/migrations21.694 s/helper6.329 s/HTTP4.951 s/operations8.687 s and vet passed. [Pending report](reports/m2-cold-restart-2026-11-11.md). Immutable incarnations/current head, compute accounting, stale-proof fencing and response snapshots implemented; runtime reflinks retained root/data with sealed one-successor handoff and predecessor retirement. Final handoff/full/live tests and guest persistence pending; no final claim.

2026-11-11: Cold restart first live157ce54c2ee0 passed cleanup with generation2 retained root/data/new boot, capacity competitor/restart409 and stale start denial. [Report](reports/m2-cold-restart-2026-11-11.md) preserves full/affected test results and corrected empty-path fixture. This predates CP1024-incarnation bound; final tests/enhanced generation3 snapshot/stale-proof/accounting/workspace checks are underway, not yet verified.

2026-11-11: Final cold restart live `service-split-8e8d3c5138c9` passed cleanup. [Report](reports/m2-cold-restart-2026-11-11.md). Final affectedrace machines35.241 s/nodeclient6.529 s/helper6.325 s/HTTP4.919 s, fullvet andfourbuilds passed. Evidence export/hashmatching and exact finalreview/PR still to be recorded; no broad milestone closure.

2026-11-11: Cold restart final [8e8d3c5138c9](reports/m2-cold-restart-2026-11-11.md) evidence finalized with235 exact hashes, three-generation root/data persistence, new boots, compute release/reuse and stale proof/snapshot checks. Fresh parent containers/services/firewall unchanged. Final race/vet/fourbuilds passed; review/PR pending. No full milestone closure.

2026-11-11: Cold restart submitted as [PR #36](https://github.com/ccycv/agents-cloud/pull/36). Code review found no blocking issues; exact final commit review and merge state are recorded on the PR. Source-bound lab evidence is complete for this bounded increment; M0–M7 remain open.

2026-11-11: [PR #36](https://github.com/ccycv/agents-cloud/pull/36) merged `95cea499`, reviewed `9a54a6f`. Current fixed-profile lifecycle includes cold restart and correct compute accounting. Proposed next persistent-runtime network ownership/isolation, then authenticated machine access/UI and broader concurrency/two-host evidence. Original M0–M7 gates unchanged. SSH clarification: user requested “check now”; subsequent strict SSH passed existing known_hosts with no modification, not a supplied fingerprint verification.

2026-11-11 selected next increment: `codex/running-delete` closes source-plan Delete semantics through durable running-machine stop→delete orchestration and current-head fenced proofs. Pending/unknown ownership stays fail-closed; no disk removal or reservation release before exact verified completion. Networking/access remain subsequent work, full goal unchanged.

2026-11-11: Running-delete [8400aeb18dbc](reports/m2-running-delete-2026-11-11.md) passed cleanup and237 exact hashes. Race machines37.847/node8.674/HTTP5.063 s, vet/fourbuilds passed. Parent containers/firewall unchanged; Askio validationservice ea83c2abc96b stopped with inactive/dead/success read-only fields, cause not inferred. No parentwrites/fullpreservationclaim. Review/PR pending; proposed concurrent networked machines unimplemented and broad gates open.

2026-11-11: Running deletion submitted as [PR #37](https://github.com/ccycv/agents-cloud/pull/37). Code review found no blocking issues; final exact revision review/merge recorded on the PR. Next substantive work is concurrent networked persistent machines; full goal remains open.

2026-11-11: [PR #37](https://github.com/ccycv/agents-cloud/pull/37) merged `b15ba0b`, reviewed `d11612c`. Active [concurrent networked runtime](architecture/concurrent-networked-runtime.md) targets two persistent guests, aggregate local capacity, signed network mode and unique durable allocations. Required unchanged-peer lifecycle/isolation and noNIC compatibility; unknown ownership failclosed. Implementation/tests/live pending; no qualification credit yet.

2026-11-11: Concurrent-runtime implementation in first validation: optional root runtime_capacity aggregate budgets and monotonic UID/GID allocation, original-create workspaces, signed optional network mode/migration15, 32-slot durable network journal and identity-checked cleanup. [Pending report](reports/m2-concurrent-networked-runtime-2026-11-11.md). Fixed guest shape, lab2guests, unknown blocks work, noGC/arbitrary forwarding integration. No validation result claimed yet.

2026-11-11: Concurrent networked runtime [d8c326387dbc](reports/m2-concurrent-networked-runtime-2026-11-11.md) passed cleanup and249 exact hashes. Bothrunning/thirdadmissiondenied/interVMdenied/coldrestartdata/peerPIDnetworkdata/agentrestart/bothdeleted/dualhelpercleanup/noresurrection assertions passed. Only managed_smoke.py differs from validatedfull5 Go/binaries. Fresh09:15→10:36 parent containers/services/firewall preserved; olderbaseline drift separate. Next machine UI/discovery/access path; fullM0/M2 and broader gates open.

2026-11-11: [PR #38](https://github.com/ccycv/agents-cloud/pull/38) merged `5f8f427bc7c097abf71aceae267e9aaca04d1e43`, reviewed `c4f9ac636c9f332f280d700aa86be7dbdd7a60e8`. Active project machine discovery/lifecycle UI covers eligible templates, can_manage, operation/state display and replay-safe controls. [Acceptance](architecture/project-machine-ui.md). Actual two-machine browser flow, persistence, running delete, permissions/uncertain retry/mobile checks pending. M2 remains partial; no terminal/desktop/CLI/SSE or broader milestone completion inferred.

Project-machine UI attempt67a failed overall after Stop/qualification-renewal deadlock, cleanup verified; scoped replay/two-running/auth/reload checks passed. CSS clipping and typed deferred-renewal control flow fixed; expired challenge still requires explicit recovery. New source-bound run pending. Parent failed-run before/after unchanged. No fullM2closure.

2026-11-11: Project UI [run 9cf7909a5d43](reports/m2-project-machine-ui-2026-11-11.md) passed with cleanup and 254 matching hashes: two running guests, exact lost-response replay, generation-2 data persistence with the peer preserved, authorization and revocation clearing, desktop/mobile layout, and both deletions during deferred renewal. Explicit recovery while empty restored qualification; automatic active-fleet renewal remains open. The normal QGA channel and ping were restored after the harness. The parent comparison preserved seven containers, 54 services and firewall rules. All 20 JavaScript tests passed; captured node race tests passed in 7.119 s and command tests in 1.013 s, with vet and four Linux builds passing. Full M2 and M0–M7 acceptance remains incomplete.

2026-11-11: [PR #39](https://github.com/ccycv/agents-cloud/pull/39) merged `421e8893982277c2e8436d5d43077051c78f86fb`, reviewed `a423fca700501f9223a07587e987935dd86b60fc`. Active authenticated CLI work is isolated in the user-CLI worktree. Initial tests/builds and read-only TLS smoke passed; [full two-guest lifecycle and lost-response acceptance](architecture/authenticated-user-cli.md) remains pending. No full CLI or milestone completion claim.

2026-11-11: Authenticated CLI [12e4e511fc13](reports/m2-authenticated-user-cli-2026-11-11.md) passed cleanup and 260 hashes. Exact lost-response/process replay, cached no-POST result, two networked guests, root/data cold restart, running delete with peer preservation, permission denial and reservation/logout cleanup verified. Initial unchanged-source race/vet/Linux+Darwin builds passed; native Darwin receipt is storage-only. Parent containers/firewall and54baseline services preserved, systemd-timedated additionally active without attributed cause. SSE separate; full M2 remains open.

Current continuation: PRs #39/#40 merged. Operation-scoped SSE endpoint is in validation in its separate worktree. Race auth11.178 s/HTTP23.300 s/operations12.508 s, vet and control-plane build passed. [Report](reports/m2-operation-events-2026-11-11.md). Actual standalone process smoke pending; synthetic transitions only, no UI/CLI consumers or guest runtime proof. Full M2 and broader gates remain open.

2026-11-11: [Operation SSE endpoint](reports/m2-operation-events-2026-11-11.md) actual run6b7f9d9b0e7b passed62.658 s with cleanup and262 hashes. Restart/replay0–2, terminalEOF, rollback/cursor negatives,60-second10-heartbeat stream, revocation and unchangedoutbox verified; race/vet/control-plane+vmctl builds passed. Parent currentbefore/after containers/services/firewall identical. Syntheticoperations only, no consumers/guestclaim; fullM2 and renewal/broader gates open.

2026-11-11: Operation event consumers in progress. Synthetic actual browser desktop/mobile passed with duplicate suppression, authoritative status and five opens/five closes;31JS tests passed. CLI race4.544/1.056 s, vet and CP/vmctl builds passed; actual TLS smoke pending. [Report](reports/m2-event-consumers-2026-11-11.md). No guest-runtime or active-fleet renewal completion claim.

Consumer finalization: actual TLS b693bc9101a4 passed in66.178 seconds with cleanup and265 matching hashes. Same CLI watch survived control-plane SIGKILL/restart, emitted authoritative snapshots, reached terminalrevision2 and rejected gap409 without reset. Synthetic fixtures only; no consumer-specific parent comparison was captured. Browser and CLI acceptance complete within this scope, broader gates open.

Continuation: PR #41 merged `d136129`, reviewed `ebd0146`; consumer PR #42 merged `b94f073`, reviewed `a728ecc`. Active-fleet qualification [run 07a97dc1f24f](reports/m2-active-fleet-qualification-2026-11-11.md) passed both real renewals with two guests' PID/boot/root/data/network preserved, both deleted and cleanup verified. All 272 source hashes matched. Parent containers/firewall and all previously running services were preserved; one additional Askio validation service was observed without attributed cause. Initial setup failures remain documented. Next is bounded owned guest exec, then authenticated API/node/CLI delivery; full M0–M7 acceptance remains open.

2026-11-11: Qualification PR #43 merged `7df73c`, final review `611263c`. Active [M3 helper guest-exec foundation](reports/m3-guest-exec-helper-2026-11-11.md) adds the shared immutable command, dedicated grant and owned durable executor. Command/grant race and vet passed; runtime fixture trust/timeout failures were corrected without relaxing production trust and final checks remain pending. No actual helper execution or public API/node/CLI acceptance is claimed. All broader milestone gates remain open.

2026-11-11: Supported delegated-runtime cgroups are in progress in their own worktree. The lab fixture no longer prepares root sibling cgroups; product-owned systemd delegation and repeated-run acceptance are pending. [Report](reports/m1-delegated-runtime-cgroups-2026-11-11.md). No reboot or broad milestone completion claim.
2026-11-11: [Helper guest exec](reports/m3-guest-exec-helper-2026-11-11.md) actual run `150186a19f4c` passed in 522.810566 seconds with cleanup and 285 matching source hashes. Two guest root/data markers, exact replay with one side effect each, four grant negatives and output/timeout bounds passed. Race/vet/build results and initial setup/test failures remain recorded. Parent containers/firewall were identical; one Askio validation service stopped with failed/exit-code 1, cause unknown and no task remediation. Public API/node/CLI delivery remains unimplemented in this increment; full M3 and M0–M7 acceptance remain open.

2026-11-13: Helper PR #44 merged `b737`. The [authenticated exec public slice](reports/m3-authenticated-guest-exec-2026-11-13.md) is implemented locally with initial and affected race/vet/build checks passing; an additional HTTP permission regression and actual two-guest TLS/CLI fixture remain pending. Private input is stdin-only, local retry state contains opaque metadata, and control-plane expiry/purge are bounded. Delegated installation is separate. No full M3 or M0–M7 completion claim.

2026-11-13: [Trusted runtime profiles](reports/m2-trusted-runtime-profiles-2026-11-13.md) are implemented with qualified-legacy-only execution and preserved historical identity. Most full-snapshot race suites passed; a normalized fixture's stale row expectation/undercut thresholds were corrected and focused validation is running. Actual explicit-profile runtime acceptance remains pending. No new image, mixed-profile qualification or milestone closure is claimed.


2026-11-13: Managed forwarding [isolated reboot acceptance](reports/m1-managed-ipv4-forwarding-2026-11-13.md) passed `service-split-d48583222529` at `6af13ea`, with verified cleanup and 356 matching source hashes. Initial apply/replay preserved PID; new-boot automatic forwarding 0→1, retained identity, fresh qualification, restricted guest networking, active-service recovery rejection and same-boot rollback tombstone passed. Original global policy 1 was restored without old-boot interface replay. Current parent containers/services/firewall were identical from 10:09:13.948899 to 10:14:47.250375 UTC. Failed `361138fbd201` remains separate evidence. Final affected serviceinstall race 1.041 s, vet, Linux/Darwin builds and source review passed; PR finalization pending. This does not close full M0/M1 or clean-host delivery. Bounded guest-file foundation work has started separately.

13 November: [PR #70](https://github.com/ccycv/agents-cloud/pull/70), source `b3c28cb`, passed managed local publication run `5da53d8df206` in 1235.337350 seconds, with cleanup and 546 matching source hashes. The 3 GiB pair was reconstructed from stored objects after local-pair deletion; 41 exact fixture objects were removed and the fixture then released its remote charge. Current parent containers/services/firewall were unchanged. Three earlier failed attempts remain recorded. Per-chunk full artifact validation made publication slow; performance and live worker-crash recovery precede broader qualification. Full M0–M7 remains open.

13 November: live publication worker-crash run `5db81b905951` passed in 1219.113580 seconds at implementation `2b60e5e`, with 550 matching source hashes, cleanup and unchanged current parent state. The exact uploaded-chunk/absent-manifest boundary was rechecked while the owned node was frozen; automatic restart recovered the same command. The 3 GiB pair was reconstructed after local deletion and 41 fixture objects were disposed of. [Report](reports/m4-publication-worker-crash-2026-11-13.md). Dispatched cancellation/drain with retained remote cleanup debt is next; independent storage and full M0–M7 remain open.

13 November active increment: [dispatched cancellation/drain](reports/m4-publication-cancellation-2026-11-13.md) source checks passed, including schema 23, transaction races/rollback, node cancellation/join/replay and helper before-Begin tombstones. All 560 source hashes matched. Actual run `7aa0a1af0fc3` passed in 621.365881 seconds with cancellation/debt/disposal checks, cleanup and unchanged current parent state. Source `90e887c` retained all 560 matching hashes; no full M4 claim.

2026-11-14: [PR #75](https://github.com/ccycv/agents-cloud/pull/75) allocation-stage recovery passed the process-crash matrix, 24 guest-reset resume/abort cases and installed-helper managed restore `a056c964f1b3` at `2d8574c`, with 65 guest commands, cleanup, 604 matching live hashes and current parent preservation. [Evidence and retained failed attempts](reports/m4-import-allocation-recovery-2026-11-14.md). Cleanup-only `4165a3a` passed four macOS/Linux tests; 605 final delivery hashes match. Earlier admission records, physical power loss, second-host/storage and full milestone gates remain open.
