# Two-cycle external network acceptance passed

Run `4b534e90c09725ac9d48abd60aaee859`, attempt 2, completed two requested and two
observed checkpoint-network cycles. Guest report `service-split-37c0ed4b60fc`
passed with verified cleanup in 944.868184 seconds. Its original controller
acceptance records `completed:true`, `external_witness_verified:true` and
`post_release_progress:true`. This is actual two-cycle acceptance; the separate
100-cycle acceptance gate remains open.

The held gate was operation `bce7f8f12ef592baa12b7f673bbd926f`, externally observed
at sequence 308 across 18 held samples. The controller retained per-gate clock
windows and release evidence, then verified progress after release. The guest's
last acknowledged sequence 835 and the final retained witness sequence 1045 are
different observations and must not be conflated. The latter was sampled at
08:02:51.316014 UTC on 2026-11-17; it is not a claim about the endpoint's state
at some later rotation.

Guest report SHA256 is
`1425c5449514a7b456c160b130cde5e5cb86a926898d4fefc78fea8e6930bae2`.
The operator independently reran the exact acceptance validation and typed
terminal cleanup checks against retained artifacts; both passed. Controller
source was `b370b024de60a74a3e1349b437193566f75a1862`. Supervisor PID 26293 recorded
controller PID 26298 exiting 0 at 08:02:51.467170 UTC. Launcher QGA 1056 exited 0.
The [sanitized receipt](evidence/network-two-cycle-4b53/result.json) binds the
original acceptance, report, terminal, release marker, witness samples, clock
windows and independent-validation hashes.

## Attempt lineage and independent cleanup

The prior report `service-split-9eb629ef99d4` remains failed at installer
admission with cleanup, as documented in the
[separate failure report](network-4b53-preflight-2026-11-17.md). After the scoped
[lab02 reboot and prerequisite recovery](lab02-reboot-149-2026-11-17.md), the
operator verified that the same witness was still unconsumed at authenticated
sequence 0, with no endpoint reset. That exact lineage permits identifying this
as a second attempt on the same unused witness; it does not rewrite the failed
first attempt or the earlier incomplete 7d0 controller outcome.

Fresh post-run cleanup observation QGA 4145 exited 0 on lab02 UUID
`cb9d447f-5fc1-4e42-9358-4db0d7925d83`, boot
`d7a1d856-0f6c-4926-9782-064907e41b68`. The reviewed observer checked owned process
lineages, cgroups, netns, installation paths, service account and inactive units.
Its output records absent owned paths and not-found/inactive units with PID 0;
this fresh observation is separate from the guest's cleanup report.

The parent before/after snapshots match all four operational comparisons:
containers, services, normalized firewall hash and lab01 UUID. This is a bounded
comparison of recorded fields, not full application-health qualification. Lab02
identity is established independently through QGA. Existing apps are not claimed
to have passed additional functional tests.

Private evidence remains in `agents-cloud-network-run-4b534e90-attempt 2`, including
`attempt-lineage.json`, `witness-before.json`, the controller directory,
`independent-validation.json`, `current-cleanup-observation` and parent snapshots.
Documentation validation re-read actual receipt bytes, checked the report hash,
terminal exits, acceptance flags and two-cycle counts, and directly compared all
four parent fields. No remote action was performed while writing this report.

Next, preserve this successful two-cycle run and use the reviewed completed-run
rotation path to prepare a separate identity for the 100-cycle gate. This report
does not claim that rotation or any 100-cycle workload has completed, nor does it
close full M0–M7 acceptance.
