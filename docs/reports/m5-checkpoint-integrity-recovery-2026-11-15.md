# Pre-warm checkpoint integrity recovery — bounded acceptance

This increment follows merged PR #119. The full path is corruption before attempted warm restore, strict Resume refusal before claim, signed integrity diagnosis, explicit abort, acknowledged disk-only cold boot and typed damaged-artifact collection. Separate installed memory and state cases passed with normal cleanup and independent environment verification. Full M5 remains in progress. See the [contract](../checkpoint-integrity-recovery.md).

The final bounded outcome below is authoritative. Earlier pending statements describe their recorded validation stage, not current status.

## Source and validation boundaries

- Shared refusal DTO `e78bbf6` adds typed integrity evidence while preserving the nil legacy wire and incompatible-only branch. A concurrent test filename collision meant its initial 1.513s selector did **not** exercise the intended new DTO authority test; only the existing selected legacy test receives that credit. The missing test was restored under a distinct filename in `d079628`. Actual `go test -race ./internal/hostruntime -run '^TestCheckpointIntegrityRefusalAuthority$' -count=1` then passed in **1.449s**, covering equal compatibility, foreign manifest/host/boot/architecture, missing mismatch/evidence, claimed ownership, expiry, JSON round-trip, historical abort and evidence hash substitution.
- Host integration `ca27683d8ad3193b781d7f84409b6ef2621364bc` restricts disk recovery and damaged collection to the exact checkpoint named by the abort. Other graph members retain strict verification. Reported native focused integrity/legacy races passed in **4.070s**, final integrity negatives in **2.519s**, and vet passed. Exact source review found no blocking issue.
- Store `40888a01736c99f0b660becfa4b8086f5ea98bb7` publishes immutable inode provenance before atomic checkpoint publication, retains orphan fences, and refuses legacy adoption. Reported full checkpoint race passed in **28.784s**; focused follow-up interrupted-read/legacy replay tests passed in **1.985s**. Thirteen damaged-collection interruption boundaries are covered by source tests. Native non-root execution does not qualify the UID/GID drift case; actual Linux root execution remains pending. Vet and Linux cross-build passed. Exact reviewed source keeps ordinary Verify/ClaimResume strict.
- CP/transport tests `42d19b892e92af41a2d0e2fc4a3d1e14bb2461e1` cover equal-compatibility integrity refusal, foreign-manifest rejection and exact JSON-bound abort/cold/cleanup accounting. Actual strict HTTP-envelope node tests passed in **1.828s**. The new actual PostgreSQL full-flow test passed in **4.17s** (package **5.850s**); the reused legacy flow also passed in **3.32s** (package **4.703s**). Synthetic CP completion receipts are accounting/authority tests, not actual guest execution.
- Harness `a878e52` uses original publication provenance, exact same-FD single-byte mutation and fsync, unchanged other artifact hashes, no helper restart, equal compatibility and exact final collected-integrity binding. Initial Python 3.9 lacked `file_digest`; a streaming hash corrected that harness portability issue. Final new Python tests passed 5 cases in **0.028s**, prelaunch 7 in **0.021s**, and lifecycle 4 in **0.020s**. Source review found no blocking issue.

An initial shared-test compilation attempt encountered the store's in-progress undefined `collectWithIntegrity` method; that is not a test assertion failure or a pass. Subsequent source tests compiled after the dependency landed. Reported agent-native timings above are summaries; root-owned actual execution logs remain separate evidence.

## Historical pre-runtime acceptance gates

Frozen `40888a` was delivered as 1,230 verified source files. Actual Linux root checkpoint/host/helper/grant/node/service tests and binary build are running. Installed memory and state corruption cases are planned only after those gates pass. Each must preserve original inode/size/metadata and source ownership, prove ordinary warm refusal before claim, retain the damaged bytes through explicit cold recovery, and finish truthful typed collection with all holds released and independent environment checks.

Missing files, replaced inodes, changed size/mode/owner/link count, I/O failure, unprovenanced legacy checkpoints, disk corruption, old boot and uncertain launch remain held. This increment does not establish off-host durability, 100-cycle reliability or full M5 completion.

## Initial actual Linux run — fixture failure retained

Frozen `40888a` first full Linux run failed hostruntime after 160.853s in three new integrity-manager fixture cases. The fixture moved only the checkpoint directory and left its old ownership journal, so production Publish correctly refused reuse. The correction moves the whole synthetic store aside, creates a fresh private store, republishes through production Publish and records source exit through the real transition. No product guard is weakened; corrected execution remains pending.

The same run passed the complete checkpoint package in **32.803s**, including actual root UID/GID drift negatives, localhelper **8.544s**, executiongrant **1.097s**, nodeclient **35.029s** and serviceinstall **1.053s**. Python groups 5/4/6/7/9 passed. Existing opt-in RAM/reset cases skipped and receive no acceptance credit. Initial source manifest/build log/command are retained separately; package passes do not convert the failed combined run into a pass. No installed run is credited.

## Corrected Linux source validation — historical pre-runtime stage

Test-only `cef1bf727c62e7662fd72a4e334591aa47f2d9ec` passed exact source review. Corrected Linux hostruntime passed in **7.743s**, executing the new manager cases, shared authority and legacy coverage. All **1,230 source files**, four binary pins and the unchanged full guest candidate were verified. `test-fixture-source-equivalence.json` records that the only product-tree difference from `40888a` is `checkpoint_integrity_test.go`; no production guard changed.

Final binary SHA-256 pins:

- Control plane: `ed74aa9f92e8d7d0bb4be806cd4431286f5181f80ee0df4cf1bb36e85f706b43`.
- Node/helper: `75a099b29a7ebbe10d9013a847f59100745c3136e16c5c86adc741d21de16578`.
- vmctl: `f3c890ee326b9b8d85f8f1486a348e320672bbc7d74e5f6c487a960a289b7ed6`.

Guest preflight was clean at **08:33:43 UTC**. The first installed memory-corruption case is now running. Memory and state cases require separate terminal results and independent cleanup; neither is credited yet. The initial failed combined Linux run remains retained separately from this corrected pass.

## Installed memory case — bounded acceptance

`service-split-92a9911d9afa` at `cef1bf7` passed in **310.679968s** with normal cleanup. All 1,230 source hashes and four binary pins matched before/after. The original result SHA-256 is `8c5b8a4f768455a2d2d6aa1ca63cc18b79403e750b841827d11f2d0dad27d9b4`, archived byte-for-byte in the [memory evidence index](evidence/m5-checkpoint-integrity-recovery/memory/index.json). It contains original-inode fault evidence and exact typed damaged collection.

Independent inspection at **08:40:18.664020 UTC** verified actual run paths and account absent, forwarding zero, no owned namespaces, local storage active and old quarantine preserved. Parent containers, services and firewall matched exactly. This accepts the memory-artifact case only. A separate fresh state-artifact run is now executing; its outcome is pending. Initial Linux fixture failure and test-only source equivalence remain distinct.

## Installed state case and final bounded outcome

`service-split-121e9ec72c1f` passed in **307.665053s** with normal cleanup at the same `cef1bf7` source. All 1,230 source hashes and four binary pins matched before/after. Original state-case SHA-256 is `b00c38415a6ded15697c199489603226f8def1c34cc0e8295ddd076ce355cbda`; both installed results are archived byte-for-byte in the [complete evidence index](evidence/m5-checkpoint-integrity-recovery/index.json).

Independent inspection at **08:47:11.551820 UTC** verified actual state-run paths/account absent, forwarding zero, no owned namespaces, local storage active and old quarantine preserved. Parent containers, services and firewall exactly matched the state-run baseline. Owned PostgreSQL and private DB files were removed, with the original eight container ID/name pairs unchanged.

Both bounded artifact cases now establish pre-warm same-inode corruption, strict warm refusal before claim, signed diagnosis, explicit abort and disk-only cold recovery, followed by typed damaged collection and full hold release. The production source is unchanged from reviewed `40888a`; `cef1bf7` changes only the failed synthetic fixture. Initial failure, corrected Linux run, PostgreSQL flows and transcribed native summaries remain separately identified. This does not accept missing/substituted files, damaged disks, unprovenanced legacy checkpoints, old-boot recovery, 100-cycle reliability, off-host durability or full M5 completion.
