# Android managed checkpoint integration contract

This increment introduces a fixed image-bound Android host boot profile and explicit
resource admission calculations. It does not run a managed Android acceptance test.
Main currently lacks the historical-store collection and execution-retirement
product dependencies developed in PR123's stack. Those implementations must merge
before wiring a sustainable two/100-cycle controller; they are not duplicated here.

## Boot compatibility

`Profile.android_boot` is optional and omitted for every legacy/Linux profile.
Its version1 fields bind the exact guest Android profile hash, pinned Android
kernel, root and data hashes. The guest profile hash is the canonical typed JSON
hash advertised by the agent, not the newline-bearing profile file hash. The host requires the full2vCPU/4096MiB memory,
2048MiB overhead,12288MiB disk+12288MiB snapshot and2048PID shape. Root/data physical
sizes remain4GiB/8GiB. The initial external network mode stays isolated/no NIC;
Android's internal bridge is guest device state, not a host virtual NIC.
The existing restricted-network flag may enable qualification smoke probes while
tenant persistent mode remains no-NIC. The established qualification lane may use
restricted egress only through its unexported lane marker, exact parent ownership
and derived workspace; a serialized or tenant-supplied restricted profile refuses.
This preserves existing lane isolation without enabling a tenant Android NIC.

This selects fixed `psi=1` and `/sbin/init` when no initrd is supplied. With a pinned
bootstrap initrd, `/init ac.boot=normal` remains the entrypoint and the bootstrap
switches to `/sbin/init`. Existing disk-restore bootstrap arguments retain PSI.
There are no arbitrary caller-provided kernel arguments. The full profile hash
binds this choice through workspace ownership and existing qualification evidence;
adding the profile never qualifies an image by itself. Nil-profile serialization
and Linux boot arguments remain unchanged.

The managed candidate additionally requires the exact static BusyBox already pinned
by the Linux builder (`dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14`).
Persistent Android builds now verify amd64/no-interpreter, required qualification
applets (including nc), install it at /bin/busybox through Ubuntu usrmerge, and
include it as an eleventh manifest artifact. Cold acceptance supports this exact
extension while preserving the original ten-file candidate contract. A new immutable
candidate is required; the existing328cMHLe image is never modified.

The existing candidate is built and hash-verified but still awaits actual cold
startup/reopen. Managed readiness cannot be inferred from that build or this boot
contract. Any actual guest/kernel incompatibility must be resolved first.

## Concurrency and quotas

`scripts/lab/android_managed_contract.py` calculates exact2 or100-cycle admission.
Both modes preserve two concurrent Android machines (subject and peer) and a separate
qualification reserve. No probe or disk geometry is reduced to fit Linux limits.

| Obligation | vCPU | Memory including overhead | Disk charge |
|---|---:|---:|---:|
| Two live machines |4|12288MiB|49152MiB|
| One checkpoint store projection |—|—|49344MiB (48.1875GiB)|
| Two-store overlap before historical collection |—|—|98688MiB|
| Runtime capacity/project quota total |4|12288MiB|147840MiB (144.375GiB)|
| Qualification reserve |2|6144MiB|24576MiB|
| Helper combined admission |6|18432MiB|172416MiB (168.375GiB)|

Node runtime capacity, project quota and helper qualification reserve must each
match their contract. The host runtime-memory policy must cover the18GiB combined
runtime/qualification budget, in addition to2GiB system reserve and256MiB each for
node/helper. The preflight requires at least20.5GiB available memory and6vCPUs.
It rejects missing collection/retirement capabilities before admission.

Physical space is a separate check. Conservatively require196.375GiB free
(201088MiB) beyond already-existing immutable assets: all helper obligations,
one12GiB retained failed pair and16GiB headroom. Reflink sharing is not a promise
of free future writes. Existing failed runs, stores and live readers continue to
consume real space until their own typed cleanup proves release. No global quota,
VM shape or data disk is resized by this module.

Root's read-only parent observation found32logical CPUs, about42GiB available RAM,
267087519744bytes disk free, and an isolated lab currently4vCPU/16GiB with144GiB data.
A32GiB/6vCPU/256GiB lab is a preparation proposal only. The144GiB data file currently
allocates about122.34GiB; fully allocating256GiB would leave about115GiB parent free
at that observation. Any resize requires fresh parent reserves (at least100GiB free
both before and after worst-case allocation), terminal lab cleanup, preservation
checks and root's explicit execution. Current frozen Linux/network runs are untouched.

## Remaining controller seam

After dependency integration, the controller must bind the Android profile before
qualification, apply every resource enforcement point above, and use normal API/CLI
Suspend/Resume. Typed guest observation must use the exact resumed runtime receipt's
owned vsock identity, not an arbitrary socket path. Preserve guest boot, agent epoch,
container ID, Binder/SurfaceFlinger/ADB process identities and a live Android app RAM
counter plus fsynced data. Reconnect ADB as needed without restarting the app or
reconstructing its counter. Check display, Binder and corrected clock every cycle.

Collect only an older checkpoint after its successor is proven running, retain
failure evidence, and bound all helper/CLI/node exec journals through the existing
retirement protocol. Verify the peer each cycle and require normal typed cleanup
of all lineage/resource obligations. Run exactly two cycles first, then a separate
exact100-cycle gate. Product scheduling/UI readiness, APK/native compatibility,
scrcpy viewing and forked Android identifiers remain M6 work; this increment closes
none of those acceptance gates.

## Validation

Final source `08e7d062cb55151970fde77332912414656aa40f` received separate review
with no blockers after resolving the production qualification-lane and BusyBox
prerequisites. All three selected Android Go tests passed in isolated Linux root,
including the real `laneWorkspace` derivation and forged/serialized-lane refusals;
there were no skips. Existing containers were preserved and the owned test removed.
Earlier complete native hostruntime/runtimeprofile race suites passed27.017/1.307s;
affected native Android tests passed1.496s. Nine Python resource/binding/candidate
contracts passed, along with shell syntax, Python compilation and Linux build/vet.
[Receipts and read-only observations](../reports/evidence/android-managed-contract/index.json)
retain exact source/binary identities. These tests create no Android VM, perform
no qualification network probes and grant no actual managed-restore credit.
