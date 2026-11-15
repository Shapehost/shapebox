# Single Android API and browser lab

This fixture prepares one genuinely qualified and publicly admitted Android machine for ordinary APK and viewer acceptance. It is separate from the existing managed two/100-cycle fixture, whose six-vCPU and 20.5-GiB available-memory gates remain unchanged. It does not run checkpoints, a peer VM, raw exec installation or host ADB product operations.

Invoke the existing service-split harness with the exclusive `--android-api-config /absolute/private/config.json` option. The configuration contains exactly `candidate`, `apk`, `apk_sha256`, `kernel`, `source_commit`, and `binary_sha256` (control-plane, node-agent, guest-agent and vmctl). Paths must be canonical absolute paths; all binaries and the APK are verified against explicit hashes. There is no `cycles` or snapshot-initrd field. The harness source revision and binary source revision must be recorded separately if unchanged product binaries are reused with a newer Python fixture.

## Resource admission

The runtime keeps the approved Android shape: two vCPUs, 4096 MiB guest memory plus 2048 MiB overhead, 12288 MiB writable disks, a 12288 MiB snapshot reservation, and the existing PID limit. One runtime slot and one distinct qualification reserve each hold two vCPUs, 6144 MiB memory and 24576 MiB disk. The host policy retains a 256-MiB node limit, no node swap, one transfer slot, two GiB system reserve, 256 MiB helper reserve and 256 MiB node reserve; the runtime budget is 12 GiB.

Preflight requires four available CPUs, 14848 MiB MemAvailable and 77824 MiB free data space beyond existing immutable assets. It runs before disposable database/service setup and again before image preparation. A nominal 16-GB machine can still fail the available-memory gate; the fixture refuses to run rather than reducing the guest shape or host margin. Do not overlap network tests, image builds, qualification or unrelated workloads. The coordinator must release the prior lab lane and verify its ownership before execution.

The installer enables the existing resource envelope. Before machine creation, the fixture checks the installed helper's exact capacity, qualification reserve, policy and trust binding, and the node's identity and both relay flags. Accepted qualification must contain that same resource envelope and pinned node executable. CP capacity carries the policy hash, and the project quota permits one machine only. A second public API admission must be denied. This fixture does not change full managed acceptance requirements.

## Identity and provisioning evidence

The current service-split harness seeds isolated authentication/project identities in its disposable database. Reports explicitly label this as harness authentication, not proof of fresh normal onboarding. Runtime qualification, artifact policy approval, template creation, machine admission, capacity and quota changes use existing product APIs. No assignment or qualification rows are forged. When the separately implemented bootstrap/admin API source is composed, prefer that normal setup path and report its evidence separately.

## Ordinary browser handoff

After the assigned machine reports running, the fixture opens the existing bounded parent relay and writes a 0600 `android-api-browser-connection.json` inside its private work directory. It contains the temporary login, origin, project/machine, APK path/hash, a one-run receipt token, required checks and completion path. Do not copy it into source, shared reports or chat. The coordinator uses the shipped browser UI and same authenticated session to connect, upload/commit/install, list and launch, and to view/control/download a native screenshot. The hold lasts at most 1200 seconds within the total fixture deadline. Connection and completion files are removed when the hold ends.

The external receipt is an explicit trusted browser-run attestation, not an automatic fixture assertion that a UI was observed. It must include all checks in `BROWSER_CHECKS`, four distinct operation IDs, transfer ID, package, installed APK hash matching the supplied APK, the exact version-2 runtime binding and a 720x1280 screenshot hash. Preserve browser traces and the PNG separately. Missing checks, wrong project/machine/token, old bindings, hash mismatch, incomplete geometry or duplicate action IDs fail closed. Required checks cover viewer input denial, foreign project/session denial and export invalidation on revocation in addition to successful APK and native viewer actions. The coordinator must perform those checks; it must not write a successful receipt merely to release the hold.

Only after successful browser receipt validation does the fixture delete its machine through the public API, wait for deleted state, verify released reservations and unchanged immutable input images. Existing outer service-split cleanup proves owned processes/cgroups are gone and preserves failure evidence according to its established rules. A failed or timed-out browser run is not accepted as complete.

## Validation

Local tests: 30 Android Python checks and eight existing runtime-installer checks pass. New checks exercise exact resource boundaries, unchanged managed requirements, config pinning, exclusive parser routing, installed relay/envelope identity, public one-machine provisioning and cleanup ordering, and browser receipt rejection. Python compilation passes. This is local source validation only; no actual API machine, browser run or lab mutation has been performed by this implementation.
