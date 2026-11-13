# Persistent build execution

Updated 13 November 2026. The user requested a subagent swarm to build the documented project through a working solution, with a coordinator keeping progress and gates explicit. This queue complements the [milestone tracker](implementation-tracker.md); it does not replace the source plan or declare the product ready.

## Current verified state

The isolated nested Ubuntu 24.04 lab `agents-cloud-m0-01` runs on the nominated LAN host. Linux jailed boot/vsock/block, restricted networking,100 counted same-host checkpoint cycles, offline storage-clone tests and separate post-restore clock correction passed. The first full Android 14 boot/Binder/pressure/LMKD/loopback-ADB/software-screenshot smoke also passed and the rendered home UI was visually reviewed. Android input and selected synced values across same-container restart also passed automated and visual acceptance; full-VM Android checkpoint/cycle qualification remains open.

M1 durable operation admission, scoped idempotency, transactional outbox leasing/acknowledgement and the checksum-verified migration runner are merged. Their combined Go 1.27.3 unit, real-PostgreSQL 16.15, race and vet checks passed. Subsequent merged increments add browser authentication, node enrollment/rotation, inventory installation and the administrator node overview. Subsequent bounded M2 increments include lifecycle reconciliation, cold restart, running deletion, two concurrent networked guests and authenticated browser/CLI access. Full milestone acceptance remains incomplete.

Current integration branch: `codex/browser-terminal`. [PR #56](https://github.com/ccycv/agents-cloud/pull/56) merged as `2e0b1f53764286b5e814de2107d49d76afe43764`. Its [authenticated WebSocket relay](reports/m3-terminal-websocket-relay-2026-11-13.md) passed actual run `service-split-62bcba685881`, with cleanup and 414 matching source hashes. The [browser terminal increment](reports/m3-browser-terminal-2026-11-13.md) is now in progress; no browser acceptance is claimed. PR #55 terminal metadata/tickets is merged as `2e43515cbfd55164b48c91a99810031a877b17f1`. PR #54 owned PTY transport is merged as `f8d3a140252c827ac27c122ad328f3191f89245a`. PR #52 is merged as `7467c1a8640635706e0a3022275a56ed32292d9b`. The [authenticated file vertical slice](reports/m3-authenticated-guest-files-2026-11-13.md) passed source checks and actual run `service-split-37c4e94acf0c`: 437.369289 seconds, 380 matching hashes, cold-restart file readback and cleanup. Both earlier package timeouts remain recorded. Two rebuilt current-agent images have identical root/data bytes. Helper transport PR #51 is merged as `e9e1a1e`; foundation PR #50 as `92d46a4`; managed forwarding PR #49 as `030a622`; qualified Ubuntu profile PR #48 as `d815370`. These are bounded increments, not complete milestones. PTY foundation PR #53 is merged as `d21f3a8`. The [owned PTY transport](reports/m3-owned-guest-pty-2026-11-13.md) passed focused source checks and actual run `service-split-939e8ab6f236` in `codex/owned-guest-pty`: 435.470892 seconds, 47 helper requests, five closed sessions, cold-incarnation denial, cleanup and 394 matching hashes.

**The original M0 exit gate remains open.** No second independent dedicated test host or off-host object store is qualified. 100 Android cycles, broader active-I/O/crash/compatibility evidence and complete product milestones remain outstanding. Nested evidence does not substitute for independent hardware qualification. The earlier reconciliation comparison at 11 November 07:44:44Z observed five of eight historical baseline containers, 52 of 55 services and differing firewall rules; cause was not attributed. The later concurrent-runtime comparison at 09:15–10:36 preserved its current seven containers, 53 baseline services and firewall. These are separate observation windows, not a claim that the older baseline was restored.

## Ownership

| Role | Current responsibility | Boundary |
|---|---|---|
| Root integrator | Runtime work, module/integration changes, actual lab tests, code review and PR/merge workflow | Sole coordinator of remote mutations; preserve existing applications |
| Guest/protocol worker | Trusted smoke profile and durable operation journal | Completed replay; unfinished intent blocks a new launch; no remote mutations |
| VMM/migration worker | Real jailer runner and bounded guest vsock | Owned lifecycle and cleanup; root performs runtime execution |
| Progress coordinator | Current queue, tracker/prerequisite/report updates and acceptance gaps | No remote mutations or Git state changes; no false milestone closure |

Root owns the active durable goal. The coordinator responds to observed outcomes and proposes concrete unblocked work. This is active-session work, not a separate background daemon or scheduled automation. Future agent assignments may change as increments complete.

## Dependency-aware execution queue

| Order | Work package | Acceptance before credit |
|---|---|---|
| 1 — verified bounded scope | Active-fleet qualification renewal | Two real renewal boundaries with both peers preserved, reserved capacity, honest generation binding, recovery, cleanup and source-bound evidence |
| 2 — verified scope | Mandatory qualification foundations | PRs #22–25: challenges/expiry, automatic durable execution, fresh preflight binding, actual runtime reflink and unchanged source-image checks; see reports below |
| 3 — verified bounded scope | One qualification-bound Ubuntu base profile | Two reproducible builds, single-guest and two-peer package/cold-restart workflows passed; PR #48 merged |
| 4 | Complete remaining M1 delivery gates | Signed packaging, supported clean-host installation, upgrade/uninstall boundaries, control-plane service lifecycle, OIDC/recovery and full project role tests |
| Parallel qualification | Android input/app persistence, full checkpoint and100cycles | Real input effect and persistent app data, matching root/data/RAM/device generations, clock/ADB/display recovery, every attempt counted and failures retained |
| Parallel qualification | Active-writer/checkpoint and network failure matrix | Explicit cache mode, application quiesce/all writable FS freeze, checked fsync, fault injection, corruption rejection, IPv6/spoofing/restore-network tests |
| Resource gate | Original independent-host/off-host qualification | Verified authorized host/storage resources, exact compatibility matrix and representative repeated evidence; no purchase/deployment inferred |
| After M0/M1 acceptance | M2–M3 useful Linux product | Two-node reservations/scheduling/lifecycle, authenticated UI/CLI/events, terminal/files/desktop/private previews and persistence; cross-project negative tests |
| After earlier gates | M4–M6 durable recovery and Android product | Verified remote snapshots/forks, publication/GC races, single-use fenced resume, qualified Android workflows and failure handling |
| Final gate | M7 hardening/release decision | Reviewed isolation, power/partition/storage/cert/drain drills, bounded multi-day soak, provenance/docs and resolved blockers |

Independent bounded preparation may overlap. It must not bypass exit gates or present a scaffold as the finished product. If a hardware gate is unavailable, record the concrete missing resource and progress independent work. Do not repeatedly call the whole task blocked while useful authorized work remains.

## Next critical acceptance

Implement and validate the xterm.js browser terminal on the merged authenticated relay. Require bounded input/render queues, resize, explicit output gaps, same-shell reconnect, current authorization and project/logout teardown. UNKNOWN outcomes freeze mutations: never automatically resend or assign a new sequence. Explicit recovery may retry only exact retained input/geometry with the original sequence after same-session/epoch checks; inconsistent sequence evidence must stop recovery, never create a replacement shell. Actual desktop/mobile acceptance, uncertain-input behavior and cleanup must be recorded before credit. Process-crash relay qualification, file lost-response/crash and TTL-clock qualification remain separate open gates.


## Evidence and completed increments

Merged qualification foundations, independently scoped from later lifecycle increments:

| PR | Merged commit | Verified evidence |
| --- | --- | --- |
| [#22](https://github.com/ccycv/agents-cloud/pull/22) | `efc36c3` | [Challenges, epochs, expiry and accepted receipt replay](reports/m1-control-plane-qualification-2026-11-07.md) |
| [#23](https://github.com/ccycv/agents-cloud/pull/23) | `0e03ac9` | [Automatic installed-agent qualification and durable retry](reports/m1-automatic-qualification-2026-11-07.md) |
| [#24](https://github.com/ccycv/agents-cloud/pull/24) | `385f301` | [Fresh preflight policy and storage observations](reports/m1-preflight-binding-2026-11-07.md) |
| [#25](https://github.com/ccycv/agents-cloud/pull/25) | `33f6022` | [Runtime workspace binding, reflink isolation and source-image preservation](reports/m1-runtime-storage-2026-11-07.md) |

These receipts kept node state Validating. Latest parent observations preserve eight baseline container identities and normalized firewall rules; the existing rtkit discrepancy leaves 54/55 baseline services running. No parent service repair or complete preservation claim is inferred.

| Increment | Reviewed/merged state | Evidence pointers |
|---|---|---|
| Guest protocol and typed Firecracker adapter | [PR #5](https://github.com/ccycv/agents-cloud/pull/5), merged `fd1d648` | [Protocol/live-vsock report](reports/m0-guest-protocol-2026-11-06.md), [adapter decision](architecture/firecracker-adapter.md) |
| M0 checkpoint/network/storage/clock and Android candidate | [PR #6](https://github.com/ccycv/agents-cloud/pull/6), reviewed head `ffb87a4`, merged `f16f4b437f4394e11e895a782c2e63662211d2b9` | [100 Linux cycles/phase metrics](reports/m0-idle-checkpoint-2026-11-06.md), [network](reports/m0-restricted-network-2026-11-06.md), [storage/clock](reports/m0-storage-clock-2026-11-06.md), [Android pipeline/attempt history/render proof](architecture/android-kernel-candidate.md) |
| M1 admission/outbox/migrations | [PR #7](https://github.com/ccycv/agents-cloud/pull/7), merged `ab9b2ea` | [M1 operations report](reports/m1-operations-2026-11-06.md), [development checks](development.md) |
| M1 operation transitions/migration 2 | [PR #8](https://github.com/ccycv/agents-cloud/pull/8), reviewed `3117d285d329bae7b035a95d8abebd689b266ad6`, merged `0d56292` | [Transition/CAS/replay/upgrade report](reports/m1-operation-transitions-2026-11-06.md) |

Important immutable evidence: Linux cycle run `cycles-3757170da2f6` passed100/100 in 280.657642 seconds with empty owned cleanup inventories; final clock/checkpoint revision `ck-379e7994ac4b` passed separately; Android run `android-7411828a221f` passed in 141.431707 seconds with a separately hash-bound visual review. These used different source/binary revisions where documented; do not relabel one run as testing another revision. The reports preserve earlier failed attempts and measured limitations.

## Safety and unresolved technical gates

Runtime mutations stay inside `agents-cloud-m0-01`; parent access is scoped VM management and read-only preservation checks. No parent reboot, physical-disk formatting, unrelated application change, provider purchase or production deployment is inferred. Recheck the shared-host resource budget before adding another VM or larger workload. Two nested VMs do not count as independent physical-host evidence.

The [pinned Firecracker I/O review](architecture/checkpoint-io-drain.md) explains why pausing vCPUs alone is not an application/disk-drain acknowledgement. Snapshot preparation can log drain/flush errors without propagating them. Existing idle, synced-disk and tmpfs-process cycles therefore remain scoped; active-writer qualification needs explicit quiescence/freeze/checked durability boundaries and failure tests.

Authenticated artifact manifests, remote transfer/fencing, long-duration growth/leak observations, clock/session behavior across varied workloads and production image provenance remain separate gates. Named agent ownership is execution responsibility, not human production sign-off. The complete build goal remains active through M7.

## Historical handoffs and validation chronology

The entries below preserve what was pending at each point; they are not current status. PRs #26–34 are now merged. Refer to the current verified delivery and next acceptance sections above.

PR #10 merged as `1a98829` after exact review of `f5724e4437f500843fc16039c0ea764fe4959bfa`; the [auth report](reports/m1-browser-bootstrap-auth-2026-11-06.md) records actual tests/browser flow and cleanup. Enrollment actual-process smoke passed and PR #11 merged; rotation is now active. Guest worker owns store/tests, VMM worker owns PKI/migration 4, root owns HTTP/config/node agent/lab, coordinator owns documentation. Original M0 hardware/Android checkpoint-cycle and broader OIDC/recovery/rotation/installer gates remain open.

Enrollment live smoke `node-enrollment-794d126f39a4` passed: exact CSR/certificate replay, no-cert denial, persisted agent identity/sequence across server restart, revocation rejection and unchanged revoked inventory; cleanup verified. [Report and setup](reports/m1-node-enrollment-2026-11-06.md). Focused race/integration and full vet passed after SQLSTATE42P08 correction. Nodes remain Validating; rotation/Ready/installer/scheduler remain open. Documentation frozen for final-source review/PR.

PR #11 merged `870ea47` after review of `5b1ad7c`. Rotation ownership: root nodeclient/HTTP/lab, guest worker store/tests, VMM worker migration 5 and issuer-parent-directory fsync. Agree rotation identity/receipt/ack transaction before integration; preserve one pending private identity on retry and never treat overlap expiry as permission to silently re-enroll. Full M1 and original M0 gates remain open.

Rotation run `node-rotation-42fafe7a98c0` passed in 1.967409 seconds with cleanup: changed key/cert, same node/sequence, acknowledged old-cert denial, daemon bounded retry and recovery to sequence 5, then revocation denial without inventory update. [Report](reports/m1-node-certificate-rotation-2026-11-06.md). Response-body retry finding resolved; a fresh post-rotation read-only parent check retained all eight containers, 55 services and normalized firewall rules. Documentation frozen for PR #12 final review/commit.

PR #12 merged `f1315c6` after exact review `77507443d8bccb9fb458810a08bec4552765a382`. Current ownership: guest worker preflight observations/tests, VMM worker configuration/durable plan/tests, root CLI and read-only lab integration. Distinguish observations from passed smoke qualification; unknown storage/network conflicts must remain actionable blockers, never implied permission to format or mutate. Next after this increment is explicit scoped apply with durable journal/rollback semantics.

Actual preflight/plan run `installer-preflight-74223663279f` passed in 0.931391 seconds with cleanup: PreflightPassed, pinned artifacts, protected plan/stdout match, overwrite denial, specific wrong-digest rejection and scoped mounts/routes/sysctls/enabled-units/data-entry preservation. [Report/setup](reports/m1-installer-preflight-2026-11-06.md). Read-only XFS review fix/tests passed before live execution. No apply, reflink probe or Ready claim; final-source review/PR #13 next. Documentation frozen.

PR #13 merged `a08e7da` after exact review `68813906de14c6dcd6921d4646242fdafe9fc666` and hash verification. Current ownership: guest worker file-journal core/tests, VMM worker concrete plan-v2/fixed systemd, root CLI/ensure-enrolled startup and actual install/retry/restart/cleanup. M1-04 remains partial. Reject stale or foreign files; journaled apply must preserve unrelated services/configuration and never infer physical-device/network/package changes.

Inventory-agent apply run `installer-apply-715655bcc353` passed in 2.360598 seconds with cleanup: repeat apply preserved PID, false enable policy stayed disabled, service/control-plane restart retained identity and sequence1→2, then revocation denied updates. [Report/workflow](reports/m1-installer-apply-2026-11-06.md). PrivateDevices intentionally hides KVM from inventory service; no runtime-helper/Ready claim. Focused race/vet passed; transport ARG_MAX was corrected with chunking, not a product-test failure. Documentation frozen for final review/PR.

PR #14 merged `34b176a` after reviewed `203e84a720d7a5a60eddc4f5721245e8cfacf257` and hash verification. Next UI acceptance must show inventory state honestly, retain raw ticket only transiently, avoid token-bearing screenshots/logs and enforce current server-side admin permission even after demotion. Manual refresh is explicit; no live-stream or scheduling claim.

Administrator node overview actual TLS browser verification passed ticket lifecycle/manual refresh/revoke, actual mTLS denial, viewer/demoted-admin denial, secret clearing and desktop/mobile layout. [Report and hash-bound revision boundary](reports/m1-node-overview-2026-11-06.md). Async-generation race corrected; final permission-message-only change has separate final Node/unit/vet and browser demotion evidence. Cleanup verified. Documentation frozen for PR #15; no helper/Ready claim.

PR #15 merged `854bbc6` after exact review `7b172e1ea641dfd3bab4cf4ff77a78946a38d988` and hash verification. Active ownership: guest worker protected Unix server/config/peer credentials, VMM worker typed client/root-server checks, root helper/doctor CLI and isolated UID tests. Client-supplied paths/actions must not turn a fixed probe into arbitrary root execution. Unprivileged service integration and actual privileged VM command lifecycle remain separate gates.

Local-helper transport verification passed in run `local-helper-ce666929106d` (0.154661 seconds, cleanup verified): configured UID allowed, same-group and unconfigured root UIDs denied, fixed-path query rejected, fake non-root server rejected before HTTP, existing path and sentinel preserved. [Report and retained harness failures](reports/m1-local-helper-2026-11-06.md); [setup](local-helper-boundary.md). Focused race checks passed (localhelper 1.055 seconds, node-agent 1.011 seconds), as did vet. Documentation is frozen for PR #16 review. The result remains observation-only, with no VM operations or Ready promotion.

Final helper Linux smoke `helper-linux-0f5887b053e8` passed in 2.829733 seconds with cleanup, exact success replay, active cancellation with durable failed receipt and restart replay, and unfinished-intent rejection after restart. [Report](reports/m1-helper-linux-smoke-2026-11-06.md) preserves both earlier revisions. Focused race/vet passed after the shutdown fix. Documentation is frozen for review; no Ready or full M1 claim.

2026-11-07: PR #19 merged as `611b5a9025b053e595b331a6e766c35645503243`, reviewed `12a77fd77250a0d37117af855b7f91b12bf46f0d`. Restricted-network helper run `service-split-06a1b5cc045f` passed in 11.054126 seconds with replay, service-stop cleanup and normalized lab-network preservation. [Report, retained failures and parent service discrepancy](reports/m1-helper-network-2026-11-07.md). 121 source/module/harness hashes match. Next: generation-bound mandatory readiness and runtime reconciliation; full M0–M7 goal remains active.

2026-11-07: [PR #20](https://github.com/ccycv/agents-cloud/pull/20) merged `773a8dcc3f02e08df988409360611abd71392789` after exact review of `51bbfee622ca2410ae7d7c34816f7c3387433a76`. Host-generation receipt run `service-split-325fa9a8ecb7` now passed in 11.044107 seconds, cleanup verified, with 126 tested-source hashes matching. [Generation binding, legacy behavior and resource evidence](reports/m1-host-generation-2026-11-07.md). Control-plane challenge/expiry/invalidation and mandatory readiness orchestration remain next; local receipt success alone never promotes Ready.

2026-11-07: [PR #21](https://github.com/ccycv/agents-cloud/pull/21) merged `5d65d7bf0d1ef943a2b1a52912ef9d140f1d487d`, reviewed `a79c460db9cc99456e9963dedc5f04fff93d5315`. Control-plane qualification run `service-split-e1768cd38aac` passed in 19.965044 seconds with a fresh challenged microVM, durable acceptance/restart replay, epoch invalidation and cleanup. [Contract, tests and scope](reports/m1-control-plane-qualification-2026-11-07.md). Next: automatic helper/agent generation observation and durable challenge execution, followed by full policy-bound Ready acceptance. Full M0–M7 goal remains active.

2026-11-07: [PR #22](https://github.com/ccycv/agents-cloud/pull/22) merged `efc36c33af0e74b0c313fe784fcb26ea4c3cc1a9`, reviewed `a0b452d6beafca4c1117afde64ddd427fcfb441d`. Automatic installed-node qualification passed `service-split-b0437124e13e` in 19.785617 seconds with durable retry tests, real challenged microVM, accepted restart preservation and cleanup. [Configuration, protocol and limitations](reports/m1-automatic-qualification-2026-11-07.md). Next: complete policy/preflight binding, reviewed Ready transition and explicit pending-operation recovery; full M0–M7 goal remains active.

2026-11-07: [PR #23](https://github.com/ccycv/agents-cloud/pull/23) merged `0e03ac99808ae9cbf1bc3f0a0f3aaff0d73b2b4c`, reviewed `b1b3206959203374b529040981097402d6889f17`. Preflight-policy binding passed automatic installed-service run `service-split-baa63eee6496` in 19.756743 seconds with cleanup and 143 matching source hashes. [Checks before/after smoke and historical-evidence upgrade semantics](reports/m1-preflight-binding-2026-11-07.md). Next: product-path reflink qualification, approved artifact policy and full Ready acceptance; recovery/retention and runtime reconciliation remain open.

2026-11-07: [PR #24](https://github.com/ccycv/agents-cloud/pull/24) merged `385f30114e056d021774e7657429348ee96c9c3b`, reviewed `d63b06486ec2e0839b88b4674f1583b81ccae32d`. Product-path XFS/reflink qualification passed automatic installed-service run `service-split-9c8d4023b8dd` in 20.10197 seconds with source-template preservation, cleanup and 145 matching source hashes. [Exact capability/upgrade boundaries](reports/m1-runtime-storage-2026-11-07.md). Next: approved artifact/pool policy and Ready acceptance, recovery/retention and runtime reconciliation; full M0–M7 goal remains active.

Read-only history run `service-split-4adad537b079` passed with cleanup and 156 matching source hashes. [Report](reports/m1-journal-inspection-2026-11-07.md). Focused race hostruntime/localhelper/cmd-node-agent passed in 2.141/6.262/1.012 seconds and vet passed. Parent 08:14:09Z preserved eight containers/firewall with existing 54/55 rtkit discrepancy. Documentation frozen for review; full recovery mutation and broader gates remain open.

Final explicit recovery `service-split-5505895f4a3a` passed with cleanup and 162 matching hashes. [Report](reports/m1-qualification-recovery-2026-11-07.md) distinguishes the earlier passing revision and final save-retry fixes. Race/vet passed; parent 08:21:24Z eight containers/firewall preserved with existing 54/55 rtkit discrepancy. Missing-started-operation tombstones, retention policy and fenced runtime reconciliation remain open. Documentation frozen for review.

Fencing final run `service-split-c4390aa3e763` passed cleanup with 167 hashes; focused race/vet passed. [Report](reports/m1-qualification-fencing-2026-11-07.md) retains initial and diagnostic wrong-socket harness failures on the same product source. Parent 08:29:03Z eight containers/firewall preserved, existing 54/55 rtkit discrepancy. Documentation frozen for review. Safe retention remains necessary before prolonged unattended qualification: current limits are 1,024 qualification rows/node and 2,048 helper journal entries; no ad hoc journal deletion.

Final admission run `service-split-e31048288c15` passed cleanup and 174 matching hashes. [Report](reports/m2-machine-admission-2026-11-07.md) preserves initial pre-pool-boundary run `33d7c7571089`. Final focused race/vet passed; parent 08:38:37Z eight containers/firewall preserved with existing 54/55 rtkit discrepancy. Docs frozen for review. Next: immutable command delivery plus persistent Linux start/inspect/stop and reconciliation.

## Resumption — 11 November 2026

Runtime reconciliation's earlier final-run outcome is unknown because its temporary logs/process were unavailable on resumption. Changed lab SSH host identity requires verification requested from the user; remote actions are suspended. [Pending report](reports/m2-runtime-reconciliation-2026-11-07.md) records the evidence boundary. Continue independent local source/test review; after identity verification inspect owned journals/runtime state before rerunning. Prior parent preservation observations are historical, not current health evidence. The full M0–M7 objective remains active.

11 November follow-up: strict SSH access subsequently passed using the existing known_hosts after the user said to check now; no known_hosts modification was made. Existing VM UUID was verified and the same stopped VM started; guest service units were not found. Historical `service-split-cfd36c1a2464` was recovered with pass/cleanup, resolving its unknown outcome. Current receipt-ordering fix uses applied revisions instead of wall-clock ordering, with inverted-timestamp regression coverage; fresh full race/live validation is running and remains pending. Historical success does not qualify this revised source.

11 November validation update: fresh focused race suites and vet passed. Live attempts `64587293342c` (missing post-boot cgroup delegation) and `f92c962e30f9` (qualification not ready with forwarding reset to 0) failed with verified cleanup. Root restored required cgroup controllers and IPv4 forwarding only inside the isolated VM; no parent changes. These are explicit reboot prerequisites, not delivered installer persistence. Third run is active; final runtime acceptance remains pending. See the reconciliation report for timings and retained attempts.

Final reconciliation `service-split-eb9c81f5efd9` passed cleanup with205 VM/local hashes matching and fresh race/vet. Final review/PR pending; documentation frozen. Current parent comparison at2026-11-11T07:44:44Z shows historical baseline drift (5/8containers,52/55services,firewall differences), not full preservation; no cause inferred or parentapp/firewallwrites performed. Full objective remains open.

Final deletion run `service-split-7bda116df70b` passed with cleanup and217 exact hashes. Fullrace/vet plus affected allowlist-fix checks passed; two earlier failures retained in the report. Fresh immediate parent before/after containers/services/firewall unchanged, without claiming restoration of the drifted Nov6baseline. Review/PR pending; docs frozen, fullgoal remains open.

Cold restart final8e8d3c5138c9 evidence exported and235 hashes matched. Root/data markers survive generations2/3; compute release/reuse, capacity conflict disk preservation, stable old start snapshot and stale stop/observation fencing verified. Parent immediate containers/services/firewall all unchanged. Report finalized; review/PR pending, broader gates open.

Running-delete final8400aeb18dbc passed cleanup with237 exact hashes, focusedrace/vet/fourbuilds. Parent containers/firewall unchanged; one Askio validationservice stopped, inactive/dead success fields do not establish cause. No parentwrites or fullpreservation claim. Review/PRpending; docs frozen. Concurrent networked machines remains proposed next work, no implementation credit.

Qualification renewal remains an explicit follow-up gate: renewal begins about one minute before expiry, but a fleet holding the workspace prevents the new smoke. Deferred handling preserves cleanup; expired challenges still require explicit recovery/drain. Fresh UI-fixture qualification is bounded test preparation, not a production renewal solution. Implement safe renewal with active fleet/reservations after current UI/CLI work or before higher milestone promotion, preventing periodically stuck new starts.

Project machine UI final `9cf7909a5d43` passed with cleanup and 254 matching hashes. Lifecycle, authorization, retry, mobile layout and deletion during deferred renewal were verified. Explicit recovery while empty restored qualification; automatic active-fleet renewal remains open. The normal QGA channel was restored and ping passed. Browser, tunnel and password file were cleaned up. The fresh parent comparison preserved seven containers, 54 services and firewall rules. CLI, durable events and wider milestone gates remain open.

Authenticated CLI final12e4e511fc13 passed with 260 matching hashes and cleanup. Native Darwin evidence covers storage permissions only; remote Linux fixture covers actual TLS lifecycle. Parent baseline54services/containers/firewall preserved, with transient systemd-timedated additionally active and no cause attributed. Next operation SSE remains separate work; full milestone gates stay open.

Operation SSE endpoint verification passed with exact replay, terminal EOF, bounded60-second stream, revocation and unchanged dispatcher state. Parent current interval containers/services/firewall identical. This is synthetic operation evidence, not guest runtime or UI/CLI consumer integration. Safe active-fleet qualification renewal is the next correctness gate; broader goal remains open.

Current consumer continuation: native loopback browser SSE/snapshot behavior and31JS tests passed against synthetic fixtures; actual TLS CLI smoke b693bc9101a4 passed in 66.178 seconds with cleanup and 265 matching hashes after race/vet/build checks. [Report](reports/m2-event-consumers-2026-11-11.md). No guest-runtime claim for the consumer fixtures. Active-fleet renewal subsequently passed its separate two-window acceptance; see the qualification report.

## Next product-image implementation boundary

The [minimal Linux product-image proposal](linux-product-image-plan.md) is an unqualified candidate, not delivered image support. After delegated installation and authenticated exec acceptance, first implement exact trusted resource profiles and durable mixed-profile reservation accounting, then a reproducible Ubuntu minimal builder and actual package-install/cold-restart persistence acceptance. File transfer and persistent PTYs follow. Current delegated replay and public exec live gates remain open; this proposal does not bypass them.

13 November continuation: a fresh SSH connection passed strict host-key verification and returned the expected parent hostname; no trusted-key/configuration changes were made. Terminal WebSocket relay integration is in progress: bounded broker, outbound authenticated node worker, and browser gateway source are drafted. Expiry-capped grants and combined transport/database validation remain pending; no public terminal or browser acceptance is claimed. Remote mutations remain limited to the isolated lab VM.

13 November terminal relay acceptance: source/harness `71b663dd74bd066ed5229658d40f2b2b826d4024` passed actual run `service-split-62bcba685881` in 405.890796 seconds with cleanup and 414 matching tracked-source hashes. The public cookie/ticket WebSocket path through the outbound node, helper and jailed guest verified same-shell reconnect, exact input replay without duplicate writes, resize, ticket replay and ownership denials, private lease redaction and original-auth cold-incarnation rejection. Source race/integration/vet/build checks passed after the retained initial compile failures. Parent current containers/services/firewall were equal across the immediate run window. Browser xterm UI and process-crash/lost-reply injection remain unverified; full M0–M7 stays open. [Report](reports/m3-terminal-websocket-relay-2026-11-13.md).
