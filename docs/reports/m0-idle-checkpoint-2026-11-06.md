# First idle Linux checkpoint experiment — 6 November 2026

Root reported a successful same-host full checkpoint/restore in the isolated `agents-cloud-m0-01` lab: run `ck-9644b80b300d`, harness SHA-256 `8d9866153094d9fb048138fc3328f469d5212942e0a8ae2c340f7e02db629679`. The source and restored guest had boot UUID `53a77f3b-52cc-4fe2-809c-43460c4c5839`, matching root/data disk markers, and successful cleanup. The [first exported receipt](evidence/m0-checkpoint/ck-9644b80b300d.json) binds the result to artifact hashes; the final reviewed commit remains to be recorded.

The [harness](../../scripts/lab/checkpoint_smoke.py) starts a networkless jailed Linux guest, writes markers to both writable disks, syncs the idle workload, pauses the guest, creates a full memory/device snapshot and reflinks both disks. It fsyncs the generation artifacts and local checksummed manifest, terminates/reaps the source and checks its cgroup is empty before restoring into a new jail/network namespace/cgroup. Fresh vsock connections check readiness and the preserved boot identity/disk markers. The immutable memory inode stays referenced until the restored VMM exits; scoped cleanup then removes the disposable run.

This proves a first idle same-host experiment, not full M0-07 qualification. It does not prove active-I/O quiescence, process counter/session recovery, crash recovery at transaction boundaries, remote transfer, authenticated manifests, corruption rejection, cross-host compatibility or the hundred-cycle gate. The manifest is checksummed local evidence, not a signed artifact. Source/restore run limits and binary hashes should be assessed from the exported receipt. Android qualification remains separate.

M0-05, M0-07 and M0-08 are now in progress: raw-disk coordinated generations, a full snapshot and fresh vsock reconnection/memory retention have first experimental evidence; clone growth/full-copy fallback, fault/reset/clock/session recovery and remaining checkpoint assertions are open. Next tests should add corruption rejection and repeated counted runs, then active process/data state with explicit quiescence boundaries.

## Extended process and integrity experiment

Root subsequently reported `ck-9f44a7b389a1` passed with harness SHA-256 `a015eac1b0428a83d7974937cfcde17b4d18455695ffb49af59c3492d474bded`: guest process PID270/starttime93 survived and its counter advanced 3 → 4 → 5, eight corrupt copies were rejected, and cleanup passed. This extends the initial idle evidence with a process-state assertion and bounded integrity negatives; it still does not establish general active-I/O quiescence or crash recovery. The [extended receipt](evidence/m0-checkpoint/ck-9f44a7b389a1.json) should be present in the final PR. Root also reported unchanged eight baseline parent containers,55 services and normalized firewall rules.

## One hundred counted Linux cycles

The [combined runner and all100receipts](evidence/m0-checkpoint/cycles-3757170da2f6.json) records **100/100 successful cycles** in280.657642seconds for `cycles-3757170da2f6`. Every counted cycle includes source boot/readiness, root/data markers, full checkpoint, source exit, same-host restore, preserved running tmpfs counter process and cleanup. Corruption negatives ran on the first cycle; they were not repeated100times. Input hashes were pinned by the runner: checkpoint harness `fd02f53423bd89bdf251b6106b4f82f908017010b109c7273a8bdad7b430eaf3`, runner `e3e45564f22a475a1d9bc80cae9bae807db796f00e7e942bc540dd59c04a20a4`.

Measured phase distributions below use nearest-rank percentiles across100samples, with no dropped successful samples. Values are seconds:

| Phase | p50 | p95 | Maximum |
|---|---:|---:|---:|
| Entire cycle including harness work | 2.769655 | 2.820391 | 3.170247 |
| Build source disks, boot and ready | 1.567807 | 1.604773 | 1.644845 |
| Pause acknowledgement | 0.002343 | 0.002802 | 0.003761 |
| Full memory/device snapshot while paused | 0.188615 | 0.201399 | 0.234600 |
| Disk clones and local manifest fsync | 0.224608 | 0.238009 | 0.257318 |
| Prepare fresh jail, launch and load paused | 0.216750 | 0.219230 | 0.223503 |
| Resume and guest ready | 0.029963 | 0.036395 | 0.041330 |

These measure this small256MiB guest in the nested lab. Source-build timing is not a standalone cold-boot benchmark; repeated cycles use warmed host caches, and no cached/uncached split was controlled. Resume timing is not a full end-to-end recovery SLO. No production capacity conclusion follows.

Before and after, owned network namespaces, cgroups and run directories were empty. Recorded data-filesystem usage increased by4,231,168bytes, consistent with retained reports; this is not a general disk-growth bound. Available memory decreased by99,516,416bytes and unreclaimable slab increased by794,624bytes across the observation. These are recorded host observations, not a leak finding or proof of leak freedom; there was no long-duration memory experiment.

M0-09 remains in progress against the source plan's independent dedicated-host qualification and broader workload/failure coverage. This completes the nested lab's initial100-cycle Linux experiment, not the full M0 exit. M0-11 now has a scoped measured baseline; Android/display, cross-host compatibility and broader resource measurements remain open.
