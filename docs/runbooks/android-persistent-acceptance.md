# Product Android startup and cold-reopen gate

This adapter uses the product-owned `agents-cloud-android` container and guest
startup services. It never invokes historical `android_smoke.py --android`, starts
a second container, imports an image itself or replaces foreign container state.
It reuses only the existing bounded jail ownership/cleanup implementation.

Root built the pinned `2ece016` candidate in39.611 seconds, exit0, and independently
verified all ten manifest files at 2026-11-15 17:54 UTC. The candidate is
`/var/lib/agents-cloud/android-images/candidate-328cMHLe`; guest-agent SHA256 is
`f5eafd36ab4c30848a7e726d822be3bcf55226626d7a77d3fa43e126b0b2d01c`.
Root/data remain4GiB/8GiB. Kernel and archive inputs are documented in
[the startup design](../architecture/android-persistent-startup.md). Candidate
mounts were absent after building; current parent container/service/firewall state
was unchanged, and existing helper/node/object-store services remained active.
These are build/preservation observations, not Android boot qualification.
[Sanitized receipts](../reports/evidence/android-persistent-candidate/index.json)
retain each observation boundary.

After the existing lab execution and its owned cleanup finish, root may stage the
reviewed adapter and its six source dependencies into a separate source directory.
Do not change an active source bundle or use the old seven-file candidate validator.
The new adapter requires the exact ten-file manifest, matching guest-agent pin,
fixed profile, pinned kernel/runtime, protected files and explicit resource preflight.

```sh
python3 scripts/lab/android_persistent_acceptance.py \
  --image-dir /var/lib/agents-cloud/android-images/candidate-328cMHLe \
  --guest-agent-sha256 f5eafd36ab4c30848a7e726d822be3bcf55226626d7a77d3fa43e126b0b2d01c
```

This starts real owned work inside `agents-cloud-m0-01` and acquires the existing
lab locks. It requires 8 GiB available RAM and 16 GiB free run space. Each guest has
2vCPU/4GiB RAM with a6GiB/no-swap jail, two CPU equivalents and2048 tasks. Only one
VMM runs at a time. The source image pair is copied once; cold reopen moves the
same writable disk inodes into the second jail after typed shutdown and verified
VMM exit. It does not clone or reconstruct the disks between boots.

The first boot must reach the typed profile-bound Android-ready stage and a
successful product startup unit. The adapter writes and verifies a synced root
marker and an Android `/data/local/tmp` marker. Shutdown requires an exact typed
acknowledgement, successful VMM process exit and empty owned cgroup. The second
boot must have a new guest boot ID and agent epoch, the same container/profile,
and both markers. It repeats readiness and typed shutdown before scoped cleanup.
This is full-VM cold disk persistence, not RAM/process continuity or managed API
checkpoint acceptance. PNG decode/dimensions are automated display checks; no new
human visual acceptance is inferred.

Reports live at `/var/lib/agents-cloud/reports/android-persistent-RUN/`, including
source copies, stage transitions, bindings, disk device/inode evidence, shutdown
receipts and serial logs. On failure the adapter stops owned VMMs before moving
writable disk pairs into the report's `retained-disks/` directory. If stop cannot
be proved, backing files remain in the owned work directory and cleanup is false.
Do not automatically rerun or delete retained failures. A passed summary requires
both the complete workload and verified scoped cleanup. Source candidate hashes
are rechecked after the workload.

## Managed Android cycles require a separate admission budget

The next adapter must use real managed Suspend/Resume and preserve Android RAM
state through two cycles before a separate exact100-cycle run. Keep the full
4GiB root +8GiB data +4GiB memory geometry. The existing conservative three-copy
projection alone is `3 × (16GiB +64MiB) =48.1875GiB` (51,740,934,144 bytes), exceeding
the prior45GiB Linux store quota before any other retained obligations. This is a
lower bound on projected checkpoint charge, not a disk-space or quota approval.

Root must inspect actual active/retained runtime readers, snapshot lineage,
store obligations and free space after prior cleanup. Add the live12GiB disk pair,
immutable candidate/build assets, logs/failure retention and free-space margin;
account for reflink CoW consumption rather than assuming all clones stay sparse.
Do not silently increase a global limit, shrink Android disks or omit probe state
to fit the Linux budget. The adapter reports the projection but changes no quotas.
Android app RAM counters, Binder activity, ADB reconnect, clocks, settled display,
fork identity, representative APKs and installed RFB viewer acceptance remain subsequent gates. M0-10/M6
remain open until their actual acceptance is complete.

## Adapter validation

Final source `61cc98e` received separate review with no blockers. Native Python
six-test suite passed in0.003 seconds; the same six contracts passed in an isolated
Linux container in0.002 seconds. Existing containers were preserved and the owned
test container removed. Tests cover exact manifests, foreign readiness bindings,
cold-incarnation/container requirements, inode-preserving movement, typed transient
errors, whole-frame deadline exhaustion and acknowledgement versus actual VMM exit.
Python compilation and diff checks passed. [Result and log](../reports/evidence/android-cold-adapter/index.json)
are adapter contracts only; no guest or container was started by these tests.

## Cold admission before allocation

Stage `android_managed_contract.py` alongside `android_smoke.py`,
`checkpoint_smoke.py`, `boot_smoke.py`, `network.py` and `lab_identity.py`.
Use fresh reviewed bundle hashes for a new run. Keep historical pins intact.

Before taking the locks and again after verifying the candidate under lock,
the adapter checks for two CPUs in its affinity mask, 8 GiB available RAM
and 16 GiB free on the filesystem holding `/var/lib/agents-cloud/runs`.
A failed reading stops the drill before run and report directory creation.
These local checks cannot reserve resources or verify free space on the
physical host backing a sparse guest disk. Keep the parent capacity checks.
