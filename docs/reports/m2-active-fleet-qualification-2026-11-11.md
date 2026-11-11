# Active-fleet qualification — verified bounded acceptance, 11 November 2026

Actual run `service-split-07a97dc1f24f` passed with verified cleanup in 2,335.508244 seconds. The renewal phase lasted 1,811.523 seconds and completed two real automatic renewal windows while two networked guests retained their PID, boot identity, root/data markers and network behavior. Both guests were subsequently deleted. Neither the clock nor qualification expiry was modified. This verifies the reserved maintenance lane in the nested lab; it does not close full M2 or M0–M7 acceptance.

[Final receipt](evidence/m2-fleet-qualification/service-split-07a97dc1f24f.json) and [tested-source manifest](evidence/m2-fleet-qualification/tested-source-sha256.json) bind 272 matching VM/local source files at tested implementation `0f4a89d` (the subsequent evidence commit changes documentation only). PR #42 consumer changes were integrated afterward; its independently tested UI/CLI files differ from that live manifest. Qualification runtime, helper and harness files remain byte-identical to the live-tested source. The receipt distinguishes control-plane rejection of a third tenant from separate focused tests of helper reserve accounting.

| Acceptance | Accepted at (UTC) | Valid until (UTC) |
| --- | --- | --- |
| Initial | 13:02:13.366399 | 13:17:13.366399 |
| First renewal | 13:16:53.654525 | 13:31:53.654525 |
| Second renewal | 13:31:12.556382 | 13:46:12.556382 |

Both renewals used generation `6df3cf366a16201fdec16cc9da3d6141984d90b74e6b6497aeebe0758de9d483`, with distinct fresh challenges and clean smoke receipts. Exact identities are retained in the final receipt. The separate derived qualification profile honestly changes the original profile identity and requires a new full qualification. Its reserve adds one vCPU, 768 MiB memory and 768 MiB disk outside tenant budgets; the parent-side one-CPU cap remains unchanged.

## Source and test evidence

[Initial race suites](evidence/m2-fleet-qualification/initial-tests.log) passed: hostruntime 5.978 s, localhelper 6.328 s, nodeclient 10.615 s, cmd/node-agent 1.012 s and enrollment 21.241 s. [Final affected hostruntime](evidence/m2-fleet-qualification/final-hostruntime-tests.log) passed in 5.428 s with vet; [localhelper and builds](evidence/m2-fleet-qualification/final-helper-tests-builds.log) passed in 6.331 s with vet, four Linux component builds and the Darwin CLI build.

Validation used Go 1.27.3 inside the isolated VM:

```sh
go test -p 2 -race -tags=integration -count=1 -timeout=3m ./internal/hostruntime ./internal/localhelper ./internal/nodeclient ./cmd/node-agent ./internal/enrollment
go vet -tags=integration ./internal/hostruntime ./internal/localhelper ./internal/nodeclient ./cmd/node-agent ./internal/enrollment
# After the final affected changes, repeat race/vet for hostruntime and localhelper.
# Build node-agent, vmctl, control-plane and guest-agent with CGO_ENABLED=0.
# Cross-build vmctl with GOOS=darwin GOARCH=arm64 CGO_ENABLED=0.
```

The retained metadata-free inspection test failure was fixed using private inspection preflight while preserving new-candidate checks. Opt-in helper concurrency permits four runtime requests separately from serial smoke. Unix-HTTP tests cover stop/inspect/signed-delete dispatch during smoke, fifth-request HTTP 503 and legacy serialization. These targeted tests supplement, rather than replace, the actual two-renewal proof.

## Parent observation

The [before observation](evidence/m2-fleet-qualification/parent-before.json) at 12:53:27.997373Z and [after observation](evidence/m2-fleet-qualification/parent-after.json) at 13:33:02.108251Z have identical containers and firewall. Every previously running service remained running. An additional `askio-phase1-original500-domain-validation-d20b46ea1a5c-v1.service` was observed; its cause is unknown. There were no parent application or firewall writes by this task. This is not a claim that the service lists were identical or that older historical baseline differences were restored.

## Retained setup failures and retry

Run `dc61a2b75a98` failed before guest boot because CPU delegation was missing at the isolated VM's root cgroup. Diagnostic cleanup then assumed a profile attribute existed and aborted. Root subsequently verified the exact control-plane PID/configuration before stopping it, removed the owned schema/work directory and empty runtime cgroup/root, and removed the unused strict agents-cloud UID61002 account. An explicit receipt records verified cleanup and its manual recovery method; this was not initially automatic cleanup.

The harness now guards absent profile attributes, catches diagnostic errors and checks missing controllers before allocating a fixture. Deliberate negative run `226212ec929a` failed as expected with automatic cleanup verified, testing that correction. Neither attempt counts as a successful renewal.

Root restored `+cpu +memory +pids` only in the isolated VM root cgroup. Parent-side capacity limits were untouched. Only harness scripts changed; Go source and prior test evidence are unchanged.

## Remaining gates

See the [maintenance-lane contract](../architecture/active-fleet-qualification.md). Broader fault/retention/upgrade qualification, independent hosts and object storage, Android checkpoint cycles, authenticated guest access and the remaining M0–M7 milestones stay open. SSE endpoint and consumer increments merged separately as PRs #41 and #42. Next implementation is the owned helper guest-exec foundation followed by its authenticated public vertical slice.
