# Android managed checkpoint integration contract

This increment introduces a fixed image-bound Android host boot profile and explicit
resource admission calculations. It does not run a managed Android acceptance test.
When it was written, the branch lacked the historical-store collection and execution-retirement
dependencies of PR #123's stack. That stack has since landed (#123 closed as contained on
17 November) and a lab controller exists (`scripts/lab/android_managed_fixture.py`); the managed two/100-cycle acceptance is still open.

## Boot compatibility

`Profile.android_boot` is optional and omitted for every legacy/Linux profile.
Its version 1 fields bind the guest Android profile, pinned Android kernel,
root and data hashes. Both the API and managed fixtures check the complete
profile file against its manifest, including the builder’s trailing newline.
They validate the typed fields before binding the SHA-256 of canonical JSON
advertised by the agent. The host requires 2 vCPUs, 4,096 MiB of memory,
2,048 MiB of overhead, 12,288 MiB each for disks and snapshots, and a
2,048 PID limit. Root and data disks remain 4 GiB and 8 GiB respectively.
The initial external network mode stays isolated with no host virtual NIC.
Android's bridge stays inside the guest.

On 15 December, the 184-byte profile extracted from the builder matched the
[retained candidate](../reports/android-builder-2026-12-14.md#evidence).
The file digest starts with `d983ed1d`. The canonical digest
`1e93d09886ebf031f91b873678c937f5ee547319b6801e57d4d2e64c94cfcb93`
matched the result of [AndroidGuestProfileSHA256](../../internal/hostruntime/android_profile.go).
Both fixture paths previously refused the file digest as a foreign guest
profile. The regression tests at `19844c8fb` use the builder's profile
text with simulated disks. Neither fixture has qualified a live guest.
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
match their contract. The host runtime-memory policy must cover the 18 GiB combined
runtime/qualification budget, in addition to 2 GiB system reserve and 256 MiB each for
node/helper. The preflight requires at least 20.5 GiB available memory and 6 vCPUs.
The managed contract rejects a missing collection or retirement capability.
The fixture supplies both flags from its expected configuration. Verify
installed support separately.

Both the single-machine API fixture and the managed fixture measure the
runs filesystem before allocation. After base setup they check the actual
runtime workspace and record its local measurements in candidate provenance.
The [capacity evidence guide](../reports/s30-android-capacity-2026-12-14.md)
identifies the three measured fields and each mode's minimums. Check the
physical parent separately before reservation, including all retained disks.

Physical space is a separate check. The managed run needs 196.375 GiB
(201088 MiB) free beyond the existing immutable assets. This covers all
helper obligations, one 12 GiB retained failed pair and 16 GiB headroom.
Reflink sharing cannot guarantee space for future writes. Count failed
runs, stores and live readers until their own typed cleanup proves release.
This module leaves quotas, VM shape and data disk sizes unchanged.

A historical read-only observation recorded 32 logical CPUs, about 42 GiB
available RAM and 267087519744 free bytes on the parent. The isolated lab
had 4 vCPUs, 16 GiB RAM and a 144 GiB data file with about 122.34 GiB
allocated. At that time the proposed 6 vCPU, 32 GiB lab with a fully
allocated 256 GiB data disk would have left about 115 GiB free on the
parent. Recheck the parent reserves before any resize. The resize requires
at least 100 GiB free both before and after worst-case allocation, terminal
lab cleanup, preservation checks and root's explicit execution.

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
installed RFB viewer acceptance and forked Android identifiers remain M6 work; this increment closes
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

## Composed managed controller

The Android controller branch composes main's image-bound Android profile and collector with the reviewed checkpoint/exec-retention stack (PR123 tip `05854e1`) and receipt-aware acceptance stack (PR138 tip `06297df`). These dependencies must ship together; this is not compatible with frozen Linux source `0e1160c` or network source `a0c6b50`. The source merge preserves both optional guest protocol payloads and rejects mixed Android/network observation requests. Existing Linux defaults remain unchanged.

The real entry point is `service_split_smoke.py --android-managed-config /absolute/private/config.json`, an exclusive mode. Its JSON has exactly `candidate`, `apk`, `apk_sha256`, `kernel`, `snapshot_initrd`, `initrd_sha256`, `cycles`, `source_commit`, and `binary_sha256` (exact control-plane/node-agent/guest-agent/vmctl hashes). Paths are absolute canonical paths. Cycles must be exactly 2 or 100. The source commit is provenance metadata, so root delivery must separately verify its source archive/inventory; the loader verifies actual binary bytes. APK and initrd pins are checked before installation. After hashing the candidate disks, the controller rechecks the initrd against the configured digest before adding it to the runtime profile. It also rechecks the APK before upload.

The controller validates the eleven-file Android candidate and exact current guest-agent, binds the kernel/profile/root/data tuple, and refuses insufficient physical capacity. It applies the reviewed full Android runtime capacity and qualification reserve to the installer and verifies them after install; CP capacity, project quota and template shape use the same contract. Host runtime memory budget is 20 GiB, with the pre-existing requirement for at least 20.5 GiB available and six CPUs. No resize is performed. A new immutable candidate built with the composed guest-agent is required; existing candidates are not modified or promoted.

After qualification and two isolated product-machine admissions, the controller waits up to 1,000 seconds for initial Android readiness. Only initial read-only Docker inspection tolerates absent-container or its explicit eight-second subprocess timeout; timed-out output is discarded. Truncation/cancellation and other failures remain fatal. It then uploads the bounded APK in argument-size-safe chunks, verifies its guest digest, installs once and launches once. It never clears app data or restarts the app. All these commands use authorized managed exec with expiring identities and receipt-aware stable-owner accounting.

Each checkpoint cycle composes the existing sustained two-disk writer with the app RAM/durable collector. Private read-only ready/Android-observe requests use the exact owned VMM PID/start ticks, executable, namespace, cgroup, jail and durable start/resume receipt. Execs remain on the normal authorized API. The binding fixes guest boot, agent epoch, container and image profile across every resume. Typed Android observation includes Binder/ADB/display checks. Both the pre-injection and post-injection F8 receipts require integer PID, process start ticks and input sequence values. Existing managed source-exit, RAM process continuity, guest clock, unchanged peer and typed historical checkpoint collection remain enabled. A failure never creates a replacement app/process or silently retries a guest command. Only the exact typed non-admission retirement response permits same-key lifecycle retry.

The existing managed loop owns checkpoint deletion and final cleanup. `android-checkpoint-progress.json` persists both managed checkpoint evidence and nested Android/disk observations; workload completion alone does not override failed cleanup. The two-cycle gate must pass first, then a fresh 100-cycle run must pass all 100 app/disk/managed checks. No local unit result qualifies either runtime gate.

Local validation covers exact Android resource contracts, rejection of legacy small quotas, input pin mismatch, exact 2/100 counts, one-time APK installation/launch, pending app failure retention, collector negatives, existing installer defaults and receipt-aware budget tests. Actual ReDroid boot namespace/proc visibility, selected Activity dump format, Android scheduling and snapshot behavior still require root's isolated lab acceptance. Root's cold startup timeout investigation and subsequent candidate acceptance remain separate evidence.

### Reviewed installation and recovery composition

The managed controller creates the guest upload with shell noclobber semantics, refusing existing files and symlinks without truncation. After the bounded ADB install command succeeds, package-manager lookup must return exactly the fixed counter package's single base APK, and hashing that installed file must match the uploaded artifact. Installation progress text is not provenance. Only then may the one permitted activity launch proceed.

Source composition includes lifecycle cleanup priority (`4288d6d`) and root mounted-device identity validation (`f851d96`), preserving their independent acceptance boundaries. The combined guest agent and Android candidate must be rebuilt from this composition before managed execution. Local validation after the installation correction: 23 Android contract/adapter tests, eight installer tests and 17 exec capacity/retirement tests passed. The exclusive-create regression exercises a real shell against an existing file and symlink; the package checks refuse ambiguous paths and mismatched installed bytes. Actual Android two/100-cycle acceptance remains pending.
