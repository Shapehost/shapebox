# Current milestone execution order

Coordination snapshot: 17 November 2026, integration `f30d6325`. This index
separates the next execution order from the historical progress entries in the
[tracker](../implementation-tracker.md) and [build log](../build-execution.md).
It does not replace the original M0–M7 requirements or establish live process
status. Recheck the original owned handles and exact revisions before acting.

## Evidence boundaries

- Lab02 is the selected fresh Linux test VM; lab01 and its retained evidence are
  preserved. [Two VMs on the same parent](../reports/fresh-m0-lab-02-2026-11-16.md)
  do not provide independent physical compute. The
  [Hetzner endpoint](../hetzner-network-endpoint.md) is an HTTP witness, not a
  Firecracker host or independent snapshot store.
- [Two-cycle network acceptance](../reports/network-two-cycle-4b53-2026-11-17.md)
  passed. The separate [100-cycle launch receipt](../reports/network-hundred-cycle-d03d-launch-2026-11-17.md)
  records an ongoing process at its observation time; no terminal acceptance is
  recorded by that receipt. Continue the original run, never infer completion
  from traffic count or launch records.
- [M3 runtime binaries and loopback TLS preparation](../reports/m3-browser-trust-preparation-2026-11-17.md)
  are local preparation. Use the separately corrected
  [APT-index-preserving builder](../reports/desktop-apt-index-retention-2026-11-17.md),
  not the older builder inside the frozen `c6` runtime archive. No new desktop
  image, persistent installation or ordinary-user workflow is accepted yet.
- [PR #281](https://github.com/ccycv/agents-cloud/pull/281) merged as `9af151f0`
  into the separate `codex/checkpoint-transition-vertical` dependency branch;
  [PR #282](https://github.com/ccycv/agents-cloud/pull/282) subsequently merged as
  `8ef5bc63` into `codex/network-retention-integration` after review of the browser
  executor's control-receipt isolation, error parsing and socket limits. This
  records its merge after the `f30d6325` baseline named above. Source tests and synthetic
  wrapper checks do not prove installed transition launch or M3 acceptance.
  Recheck review/merge status and build provenance before delivery; a dependency
  branch merge alone does not place its code in the main integration build.
  Historical grant lookup uses the configured signer and original issuance
  interval; preservation of the original signer across key replacement and the
  M7 key-rotation drill are not proved by that source increment.

## Serialized lab02 sequence

Root owns remote execution and evidence collection; source/review agents may
continue independent local work. The chosen order is **network gate → M3 with
persistent M1 checks → typed teardown → installed M5 transition proof**.
M3 and M5 share fixed service identity and installation paths. A separate database
schema does not make concurrent installations safe.

1. Observe the original 100-cycle controller and guest handle to terminal status.
   Validate its own cycle count, external witness, report, cleanup and bounded
   parent comparison. If it fails or ownership is uncertain, retain that result
   and resolve the exact owned resources through the reviewed recovery path
   before starting a different installation. Never relabel a failed run.
2. Build a new desktop candidate using the corrected pinned builder, unchanged
   pinned guest agent and existing fit limits. Deliver the separately pinned
   runtime package, establish the scoped HTTPS route and dedicated CP state,
   and qualify the actual artifact/profile/resource combination. Follow
   [persistent workflow preparation](m3-persistent-workflow-preparation.md) and
   [loopback origin/account preparation](m3-loopback-origin.md). Issue expiring
   enrollment credentials only when installation is ready.
3. Run the actual ordinary operator/viewer/foreign-project workflow: fresh
   create, initially absent exact-version package installation, terminal/files,
   desktop reconnect, cold-start persistence and cross-project/session denial.
   Include persistent M1 evidence: clean plan/apply without manual generated-config
   repair, replay of the same completed plan, restart of both sides and accurate
   identity/inventory rediscovery. Verify node revocation after the owned
   workloads, transfers and holds are settled; do not recreate identity to hide
   a failed revocation or restart check. Record each outcome separately.
4. Perform explicit typed workload and installation teardown. Verify terminal
   receipts, released or deliberately retained holds, absent owned processes,
   paths, services and forwarding state, and bounded parent comparisons. Preserve
   evidence and unrelated lab storage/apps. Do not replace configuration while
   the persistent installation or uncertain ownership remains.
5. Select and review the actual M5 candidate revision, including dependency-branch
   integration, then build and pin it. Capture a fresh source qualification with
   genuine source/target resource and policy provenance before installed
   transition execution. The [old 13345 qualification](../reports/retained-13345-transition-gate-2026-11-16.md)
   is ineligible and must not be normalized into eligibility. Prove jailed KVM
   ownership, RAM/guest continuity, ordinary observation and successor lifecycle,
   typed collection and debt release. Keep local contract, installed same-host,
   and independent-host recovery evidence distinct.

## Remaining full-scope gates

| Scope | Required evidence still separate from this sequence |
|---|---|
| M0 | Representative Linux/Android 100-cycle results, independent-host lab record, compatibility matrix and measured latency/resource baselines. Android cold/2/100 qualification remains open. |
| M1–M2 | Complete installer/revocation/restart evidence, two-host scheduling, capacity/project isolation, interrupted-create recovery and leak-free cleanup. |
| M3 | Complete combined ordinary-user workflow and remaining session/file/preview fault gates; loopback TLS is not a separate registrable preview-domain deployment. |
| M4 | Independent TLS object storage, source-unavailable second-host restore, corruption/interruption and concurrent delete/restore, retention/GC and fork credential disclosures. |
| M5 | Full failure matrix under disk/network load, immutable memory lifetime, incompatible restore and durable suspend with verified fencing on a compatible second host. |
| M6 | Admitted Android capacity, permissioned app/viewer/input workflows, representative Java/Kotlin and x86_64 apps, persistence/fork/resume and no public ADB. |
| M7 | Separate-installation metadata/artifact/key recovery, power-loss/partition/outage/rotation drills, adversarial review, multi-day soak, supported capacity, signatures/SBOMs/notices and security/operator documentation. |

Independent compute, off-host storage, encryption/key custody and release trust
remain explicit prerequisites. The coordinator maintains this dependency map;
root assigns concrete implementation and acceptance owners when each gate starts.
No broad milestone or production-readiness claim follows from this plan.
