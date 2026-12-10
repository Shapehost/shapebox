# Current milestone execution order

Coordination snapshot: 17 November 2026, integration `c9a2e880`. This index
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
  passed. The original 100-cycle attempt [failed after 12 recorded cycles during
  resume 13](../reports/network-hundred-cycle-d03d-failure-2026-11-17.md), with
  actual launch/rebind evidence but no resume completion and failed cleanup.
  Preserve the failed run and original witness; do not restart it or infer
  acceptance from traffic counts. Retained artifacts and reservations require
  typed recovery before the fixed installation can be reused.
- [M3 runtime binaries and loopback TLS preparation](../reports/m3-browser-trust-preparation-2026-11-17.md)
  are local preparation. Use the separately corrected
  [APT-index-preserving builder](../reports/desktop-apt-index-retention-2026-11-17.md),
  not the older builder inside the frozen `c6` runtime archive. No new desktop
  image, persistent installation or ordinary-user workflow is accepted yet.
- [PR #286](https://github.com/Shapehost/shapebox/pull/286) composed reviewed
  transition/toolkit source into network integration at `310fc111`, including
  the source previously isolated on the transition dependency branch and main's
  Android storage-validation evidence. [PR #287](https://github.com/Shapehost/shapebox/pull/287)
  adds sanitized resume diagnostics; [PR #288](https://github.com/Shapehost/shapebox/pull/288)
  adds current-helper never-launched retirement, reaching `e296ba79`. The actual
  failed attempt has prepared/launched records and is outside that retirement
  contract. Reviewed source now includes ordinary launched-without-completion
  recovery and explicit repair, failed-copy disposal, source-cleanup CP/node
  delivery (PR #305), selected peer stop/delete, and closed CP routing (PR #306).
  Protected source-cleanup backend and installation teardown composition remain
  required before installed execution. The separate
  [failed-d03 witness retirement adapter](failed-d03-witness-retirement.md)
  preserves the failed report and consumed journal after exact terminal proof.
  None of these source changes is an installed acceptance claim.
  Historical grant lookup uses the configured signer and original issuance
  interval; preservation of the original signer across key replacement and the
  M7 key-rotation drill remain unproved.

## Serialized lab02 sequence

Root owns remote execution and evidence collection; source/review agents may
continue independent local work. The chosen order is **failed-network recovery and typed cleanup → M3 with
persistent M1 checks → typed teardown → installed M5 transition proof**.
M3 and M5 share fixed service identity and installation paths. A separate database
schema does not make concurrent installations safe.

1. Preserve the terminal d03d failure and complete reviewed typed recovery for
   its ordinary launched-but-unacknowledged resume. Do not convert it into a
   never-launched retirement or a successful resume. Independently settle the
   preceding held checkpoint/source lineage, failed copy and machine holds.
   The peer has a protected normal stopped receipt; use exact ordinary stop
   reconciliation and typed deletion after fresh resource verification, not
   owner-loss recovery. As of 16:00 UTC, recovery, disposal, source cleanup and
   peer stop/deletion are receipt-verified, CP holds are zero and the restricted
   CP is stopped ([report](../reports/retained-d03-peer-cleanup-2026-11-17.md)).
   Reviewed typed installation teardown and witness retirement then remained.
   The first teardown run at 16:52 UTC [refused at `plan`](../reports/retained-d03-installation-teardown-2026-11-17.md)
   on three fixture symlinks in the managed run, so nothing was applied. PR #337
   fixed that. The second attempt at 17:12 UTC stopped before `plan`: the survey
   found no refusal, but the plan's `install_file_drift` would also list the
   unhashed enrollment ticket, which the runbook does not allow. PR #341
   (merge `ddb2bd5b`) changed the tool to report it separately. The third
   attempt at 17:23 UTC [applied the teardown](../reports/retained-d03-installation-teardown-2026-11-17.md#third-attempt-1723-utc-teardown-applied-and-independently-observed)
   with a binary rebuilt from that merge, and a separate read-only observation
   confirmed it. The installation teardown part of step 1 is **done**. Witness
   retirement is the only step-1 item left, and it is pending. Its absence
   evidence must be observed fresh on lab02, so it should run before step 2
   reinstalls the fixed service identity and paths.
   **Status at 19:26 UTC:** phase 2b passed, and the execution review approved
   phase 3. The phase 3 window at 19:24 UTC
   [stopped before the archive](../reports/failed-d03-witness-retirement-phase3-2026-11-17.md).
   The operator driver's own transfer check failed. The evidence was not at
   fault: every pinned tool succeeded and the hashes match. The witness is
   **not** archived, and its service is unchanged. A new review must accept the
   driver fix and approve restaging. Then a fresh phase 3 window can run. Step 1
   stays **open**, and lab02 is **not** released for step 2 (M3).
   **Status at 20:15 UTC: step 1 DONE.** Execution review 2 approved the
   driver fix and restaging. The
   [phase 3 retry](../reports/failed-d03-witness-retirement-phase3-retry-2026-11-17.md)
   archived the witness: `window` exited 0, the receipt says `phase: archived`
   (`62eeabff…`), and the read-only post-check passed. The service is stopped,
   the state has moved into the archive, the credential is preserved and no
   identity was generated. Lab02 stayed on boot `d7a1d856…` with nothing
   installed. It is **released** for step 2 (M3). The original d03 run stays
   failed and earns no acceptance. The endpoint unit is still enabled for boot,
   and disabling it is a
   [pending reviewed action](failed-d03-witness-retirement.md#pending-action-disable-the-endpoint-unit-not-executed).
   It does not block M3, which does not use the endpoint.
   Verify terminal receipts, reservations, forwarding, owned service paths and
   parent preservation before reusing the installation. Keep the original
   witness and historical failure records unchanged. Never restart or reuse the
   failed run; a later fresh 100-cycle attempt requires its own reviewed
   configuration, new identity/witness preparation and acceptance evidence.
2. Build a new desktop candidate using the corrected pinned builder, unchanged
   pinned guest agent and existing fit limits. Deliver the separately pinned
   runtime package, establish the scoped HTTPS route and dedicated CP state,
   and qualify the actual artifact/profile/resource combination. Follow
   [persistent workflow preparation](m3-persistent-workflow-preparation.md) and
   [loopback origin/account preparation](m3-loopback-origin.md). Issue expiring
   enrollment credentials only when installation is ready.
   **Status at 20:31 UTC on 17 November:**
   [partial, stopped for tooling review](../reports/m3-lab02-step2-2026-11-17.md).
   - Done:
     - desktop candidate `candidate-bXdzgpYY` (root `36496d08…`, data `543a7a2d…`), built by the corrected builder with agent `57bd6854…`; it keeps the snapshot APT indexes and `hello=2.10-3build1` is absent;
     - signed release `v0.0.0-lab+m3.f0544afa` (archive `b9dee4ec…`), verified and extracted on lab02.
   - Not done, because they have no committed tooling: the route, the CP state and the node inputs. The proposed tool is in PR #378. Nothing is installed, no ticket was issued and lab02 was not rebooted.
   - Step 3 has not started.

   **Status at 06:37 UTC on 18 November: step 2 DONE.** The
   [installation run](../reports/m3-lab02-install-2026-11-18.md) used the
   pinned tool (`6754ca3c…`) and finished with the node **Ready**. Every step
   exited 0, nothing was repaired by hand, nothing was rebooted, and the parent
   comparison is equal. Done:
   - the route: tunnel up, allow and deny tests passed;
   - the CP and its single bootstrap redemption;
   - operator, viewer and foreign users, each in their own project with an owner;
   - the ticket, then `node-prepare`, preflight, plan and apply;
   - the policy, capacity, quota and template;
   - automatic qualification.

   The installation is left running for step 3.

   **Step 3 status:** the ordinary-user workflow has **not run**, because the
   browser executor's guardian refuses a Docker 29 diagnostic during cleanup
   ([report](../reports/m3-lab02-step3-2026-11-18.md)); the fix is in
   [PR #384](https://github.com/Shapehost/shapebox/pull/384).
   [Persistent M1](../reports/m3-lab02-persistent-m1-2026-11-18.md) outcomes so far:
   - clean plan/apply: pass;
   - completed-plan replay: pass;
   - restart of both sides: identity pass, with an empty inventory; live-machine rediscovery not shown;
   - node revocation: deferred until after the workflow.

   **Step 3 status at 07:00 UTC on 18 November: NOT DONE (workflow failed).**
   After #384, the executor was restaged at `183b8d64` with every pin matching and
   `validate.py` 7/7. The [workflow ran once](../reports/m3-lab02-step3-run-2026-11-18.md):
   - fresh create: pass;
   - install of the initially absent `hello=2.10-3build1`: pass;
   - browser terminal, CLI files and the browser download: pass;
   - the browser upload/download round trip: **failed**. The adapter waits for `Upload committed.`, but the dashboard shows `Transfer verified.` after a successful upload (source reading; adapter fixed later in PR #390, not yet rerun);
   - desktop reconnect, cold-start persistence and cross-project/session denial: not reached.

   The machine was settled with an ordinary delete (`runtime_drained`, 0 retained
   disks). The installation and the Ready node are retained.
   [Persistent M1](../reports/m3-lab02-persistent-m1-2026-11-18.md): live-machine
   rediscovery and node revocation are still not run. Revocation waits for a
   passing workflow, because it ends the only node identity.

   **Step 3 status at 07:36 UTC on 18 November: NOT DONE (rerun failed).**
   The executor was restaged from `bc40b917` with the PR #390 adapter
   (`f63aaf9a…`). Every pin matched and `validate.py` passed 7/7. The
   [single rerun](../reports/m3-lab02-step3-rerun-2026-11-18.md) gave these results:
   - fresh create: pass;
   - install of the initially absent `hello=2.10-3build1`: pass;
   - CLI files with an independent hash: pass;
   - browser terminal and files: not credited. The Colima VM ran out of memory and its global OOM killer killed executor processes (11 Docker `oom` events, exit 137 after 392 s) before any browser file stream opened; the container's 768 MiB limit was not the cause;
   - desktop reconnect, cold-start persistence and cross-project/session denial: not reached.

   The machine was settled with an ordinary delete (`runtime_drained`, 0 retained
   disks). The parent comparison is equal, and the installation and the Ready node
   are retained.
   [Persistent M1](../reports/m3-lab02-persistent-m1-2026-11-18.md): live-machine
   rediscovery and node revocation are still not run.
   Next: the executor memory change (PR #396: VM memory admission and
   kill-surviving diagnostics, new adapter and `stage.py` pins) is merged.
   Quiesce the Colima VM, restage, revalidate and run once.

   **Step 3 status at 09:33 UTC on 18 November: NOT DONE (rerun 3 failed).**
   The other agent's test container had cleared, and the VM had about 3.0 GiB
   available with PSI `full avg10` 0. `memory_probe.py` exited 0. The executor
   was restaged from `0e9a482c` with the PR #396 pins (adapter `8dc5b595…`); every
   pin matched and `validate.py` passed 7/7. The
   [single rerun 3](../reports/m3-lab02-step3-rerun3-2026-11-18.md) gave these results:
   - fresh create: pass;
   - install of the initially absent `hello=2.10-3build1`: pass;
   - CLI files with an independent hash: pass;
   - browser terminal and files: not credited. The adapter failed at `file_browser` (`browser_check_failed`) with no memory pressure: the container peaked at 323 MiB with `oom_kill` 0. The node's periodic mTLS certificate rotation (every ~45 min) cancelled all relays at 09:30:00. The first browser download's `prepare` waited the CP's full 15 s deadline and got `503`, and neither the dashboard nor the adapter retries;
   - desktop reconnect, cold-start persistence and cross-project/session denial: not reached.

   The machine was settled with an ordinary delete (`runtime_drained`, 0 retained
   disks). The parent comparison is equal, and the installation and the Ready node
   are retained.
   [Persistent M1](../reports/m3-lab02-persistent-m1-2026-11-18.md): live-machine
   rediscovery and node revocation are still not run.
   Next: a reviewed decision about rotation and relay requests, either a product
   fix (fail waiting relay calls when the node connection drops, or retry the
   same transfer) or an operator gate that starts the run right after a rotation.
   Then rerun once on a quiesced VM.
   Update: the product fix is merged as PR #407
   ([relay rotation continuity](../reports/relay-rotation-continuity-2026-11-18.md)).
   It is tested locally only. Deploying it to lab02 and the next rerun each need
   their own review.

   **Step 3 status at 11:41 UTC on 18 November: NOT DONE (rerun 4 failed).**
   The run used release `f0544afa`, which does not include PR #407; the fix is
   merged but not deployed. The coordinator therefore set an operator timing gate:
   the run started at 11:02:23, 1 min 52 s after the node certificate rotation at
   11:00:31. The next rotation was expected at about 11:45:31, and no rotation
   occurred during the run. The VM was quiet after about 15 minutes, with about
   2.95 GiB available and PSI `full avg10` 0. `memory_probe.py` exited 1 on its
   first run: its renderer-kill scenario hung when the killed renderer belonged to
   the page in `desktop_control`. It exited 0 on its second run. The executor was
   restaged from `5c7ba1bd`; every pin matched and `validate.py` passed 7/7. The
   runner was `cdfef15d…`. The
   [single rerun 4](../reports/m3-lab02-step3-rerun4-2026-11-18.md) gave these results:
   - fresh create: pass;
   - install of the initially absent `hello=2.10-3build1`: pass, through the detached `systemd-run` job (exit 0, 6.2 s of guest time);
   - CLI files with an independent hash: pass;
   - browser terminal and files: not credited. The adapter completed `terminal_persistence` and `file_browser`, and the node logged the browser's three file streams, but no phase receipt was written;
   - desktop reconnect: failed. The desktop stream opened (`data_ready` 11:05:36), and the adapter timed out in `desktop_control` (`browser_timeout`) at 11:06:01. The timing fits the 20 s wait for the desktop-typed control marker. This is the first run to reach the desktop stage on lab02;
   - cold-start persistence and cross-project/session denial: not reached.

   The container peaked at 329 MiB with `oom_kill` 0. The machine was settled with
   an ordinary delete (`runtime_drained`, 0 retained disks). The parent
   comparison is equal, and the installation and the Ready node (sequence 485) are
   retained.
   [Persistent M1](../reports/m3-lab02-persistent-m1-2026-11-18.md): live-machine
   rediscovery and node revocation are still not run.
   Next, for review:
   - make the adapter record the error text and a screenshot on failure;
   - wait for the desktop terminal window instead of a fixed 2 s, or verify the marker another way;
   - race each stage against renderer crashes, which is the probe finding.

   PR #417 addresses all three. Its source reading of the likely cause: the
   image has no `xfce4-appfinder`, so Alt+F2 opened nothing. The guest has not
   run that adapter yet.

   Then, on a quiesced VM, either rerun once under the same rotation gate or rerun
   after a reviewed fresh install that includes #407.

   Update: [rerun 5](../reports/m3-lab02-step3-rerun5-2026-11-18.md) never
   started, because the shared Colima VM was never free of other projects'
   containers at a rotation. The operator helpers changed in three ways
   ([report](../reports/m3-rerun-gates-m1-live-machine-2026-11-18.md)):
   - A memory-headroom gate replaces the container-presence gate.
   - The post-rotation start slot is a validated setting that `run.sh` enforces.
   - Persistent M1 live-machine rediscovery (follow-on B) has a reviewed
     procedure: one confirmed `create`, both restarts, rediscovery checks,
     then delete and settlement.

   Node revocation (step C) is defined but not performed. The new helper pins
   are filled at merge.
3. Run the actual ordinary operator/viewer/foreign-project workflow: fresh
   create, initially absent exact-version package installation, terminal/files,
   desktop reconnect, cold-start persistence and cross-project/session denial.
   Include persistent M1 evidence: clean plan/apply without manual generated-config
   repair, replay of the same completed plan, restart of both sides and accurate
   identity/inventory rediscovery. Verify node revocation after the owned
   workloads, transfers and holds are settled; do not recreate identity to hide
   a failed revocation or restart check. Record each outcome separately.
4. **Next sequence (19 November):** the [fresh-cycle runbook](m3-lab02-fresh-cycle.md)
   orders this teardown, a new signed lab release with #407, #410, #434,
   #440, #442, #444 and the node-agent lock fix #451 (under review), a fresh installation,
   the step-3 rerun and M1 follow-ons B and C, with the human decisions as
   explicit inputs.
   Perform explicit typed workload and installation teardown. Verify terminal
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
   **Plan (19 November):** the [M5 installed transition runbook](m5-lab02-installed-transition.md)
   orders this step as one procedure, with its human inputs (M5-H1–H10) and
   the gap PRs (G1–G14) that must merge before its windows can run. PR #138's
   head is this integration branch, so no source composition is missing; the
   frozen `REV_S` review replaces it. Lab02 must not reboot between the
   transition admission and the teardown (multi-generation reboot steps 3+
   are not implemented).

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
