# Managed Android acceptance (M6-01, M6-02/03/04/05, M0-10, M0-11)

`cmd/android-acceptance` runs the managed Android acceptance sequence against an
installed control plane (CP) and one enrolled Android-capable node, through the
same browser-facing API a user has. `scripts/lab/android_acceptance_observer.py`
is its read-only node-side observer. The [29 December managed pilot](../reports/android-qualification-amd-2026-12-29.md)
timed out during cold readiness and completed zero cycles. The
[first isolated boot](../reports/android-first-boot-2026-12-30.md#observations)
passed. A [second build](../reports/android-first-boot-2026-12-30.md#second-build-and-input-checks)
failed during readiness. A [fresh boot](../reports/android-first-boot-2026-12-30.md#fresh-input-recheck)
and the [next build](../reports/android-first-boot-2026-12-30.md#third-build-with-the-managed-ime)
failed at the text check. The [31 December build](../reports/android-first-boot-2026-12-30.md#landscape-check-on-31-december)
confirmed the no-editor refusal and stopped at landscape rotation.
A [fresh candidate](../reports/android-builder-2026-12-31.md#isolated-input-result)
passed the full isolated input check. A managed run needs a separate
review of the installation, authority and candidate digests.
M6-01–05 and M0-10 remain open pending the applicable reviewed runs below.

Use the following order. Each run needs authorization.

1. `cycles: 2` — M6-01 cold readiness plus the two-cycle managed gate.
2. `cycles: 100` — M0-10 (the report claims M0-10 only when `cycles >= 100`).
3. `cycles: 2` with an `m6_04` block — M6-04 representative apps, graphics
   profile and concurrent viewers (see [M6-04 steps](#m6-04-steps-optional-m6_04-block)).
   If the pilot authorization includes M6-04, you can use the combined
   configuration in run 1 and omit run 3. A separate pilot lets reviewers
   assess readiness independently of app-set failures.

`cycles` is limited to 300 so one run stays inside the client's durable request
budget (1024 request records per state directory; each cycle records three).

## What one run does

Every step uses typed product APIs. The driver never sends raw ADB, never uses the
generic exec, file, terminal or preview routes (it only checks that they are
refused), and never resubmits a mutation. Each mutation has a fresh run-scoped
request name. Polls are reads that stop at a deadline. A failed read or a missed
deadline fails the assertion. Reads must finish strictly before the deadline,
including the confirming frame of a graphics swipe. A canceled or late
confirmation cannot produce a successful swipe window. After action admission,
the three-minute default budget covers every poll, response body and terminal
result check. A shorter caller deadline takes precedence. Keep the operation ID
for diagnosis. A late reply proves neither success nor refusal.
The report records whether each assertion passed or failed.
After a failed step, the steps that depend on it are recorded as skipped,
nothing is attempted against unknown state. A step that stops the run without
a failed assertion fails as its step name, and a context that ends before every
step has run fails `run_complete`, so an interrupted run never passes. Teardown
always runs, unless `--keep-on-failure` is given.

| Step | Assertions (report `id`) |
|---|---|
| Template discovery | `M6-01.template` (exactly one matching ID), `M6-01.template_shape` (pinned Android shape), `M6-05.limitations` (complete decoded limitations match the driver release, including guest-only ADB, x86_64 only, no Google services and the reviewed acceptance label), `M6-03.template_disclosure` (exact snapshot disks, writable mounts and Android fork disclosure in the Android block and at top level when present) |
| Create and cold readiness | `M6-01.create`, `M6-01.cold_readiness`: the CP reports running, then the node observer reports typed stages `agent → container → storage → android → binder → adb → display → ready`. Each stage's first-seen and completed time is recorded. |
| Describe and first frame | `M6-01.describe`, `M6-01.binding_matches_node` (API boot/container equals the node's), `M6-02.first_frame` (complete native 720×1280 RFB frame through the gateway) |
| APK | `M6-02.apk_upload` (committed transfer matching the machine, transfer ID, filename, length and pinned hash, also required for every M6-04 upload), `M6-02.apk_install` (installed base APK hash equals the pinned probe), `M6-02.apk_list`, `M6-02.apk_launch` |
| Device operations | `M6-02.logcat` (≤1 KiB, bound to the incarnation), `M6-02.text_no_focus_refused` (guest reports no editor), `M6-02.orientation_landscape`/`_frame` (1280×720), `M6-02.orientation_stale_epoch_refused` (guest refuses a stale display epoch), `M6-02.orientation_portrait`/`_frame` (720×1280 with an epoch distinct from both the original portrait and landscape epochs) |
| Input and screenshot | `M6-02.viewer`, `M6-02.input.probe_visible`, `.tap` (button text changes), `.swipe_left` (green), `.swipe_right` (amber), `.screenshot` (native PNG, SHA-256 recorded), `.button_retained` |
| Negative checks | `M6-05.raw_{exec,files,terminals,previews}_refused` (403 `raw_android_access_not_offered`), `M6-05.other_project_denied` (a non-member's read and typed action are refused), `M6-05.adb_loopback_only` (observer evidence judged by the product's `androidruntime` parsers: guest listeners exactly 127.0.0.1, exact loopback publication, `INPUT`/`DOCKER-USER` drops, no guest NIC with `lo` present as evidence, runtime network mode exactly `isolated_no_nic`, no host ADB listener), `M6-05.startup_inspection_bytes` (both full Docker inspection lengths match the initial source and its running container), `M6-05.privilege_inside_microvm` (observer `privilege` evidence, judged by `PrivilegeVerdict`: the owned runtime process is `firecracker`, verified against the helper ownership records, alone in its operation's helper cgroup; every VMM thread runs with all four UIDs and GIDs equal to the per-VM identity (≥ 65536), seccomp mode 2 and empty effective and permitted capability sets; the runtime network mode is `isolated_no_nic`; no `dockerd`, `containerd`, shim, `runc`, `docker-proxy` or other container runtime runs on the node host, and no host process names the Android container ID, name or image; the guest's own Docker reports the container and `HostConfig.Privileged=true`), `M6-05.no_public_adb` (require an explicit TCP refusal on every configured target) |
| Stop, fork, start | `M6-01.stop`; with the source stopped: `M6-03.snapshot`, `.restore`, `.fork_disclosure`, `.fork_readiness`, `.fork_describe`, `.fork_app_copied` (probe still installed), `M6-02.apk_uninstall` (remove only the fork's probe), `M6-02.apk_removed` (new list confirms absence), `.fork_new_boot`, `.fork_container_identity_copied`, `.platform_identity_reset` (machine-id and hostname change, the hostname is `ac-<fork-machine-id>`, and the fork has a fresh SSH host key even if the source explicitly reported none), `.android_identifiers_copied` (ANDROID_ID and ADB keys are equal, as disclosed), `.fork_delete`, `.snapshot_delete`. Then `M6-01.start`, `M6-01.cold_restart_readiness`, `M0-10.cold_new_boot`, `M0-10.cold_package_retained` (durable install survives), `M0-10.cold_relaunch`, and `M0-10.cold.*`: the probe must return to the initial swipe colour and button image, then reproduce the first launch’s single-tap image. |
| N checkpoint cycles | Per cycle: `M0-10.suspend` (checkpoint and machine suspended, with a receipt), `M0-10.resume` (warm v5 `machine.resume` of this cycle's checkpoint, no cold fallback), `M0-10.binder_display_ready` (node stage `ready` on the same guest boot), `M0-10.same_incarnation` (same guest boot, agent epoch, profile digest, container and container epoch), `M0-10.adb_loopback_only`, `M0-10.clock` (guest `CLOCK_REALTIME` within tolerance of host time, bracketed by ordered host readings. All three readings must be positive and guest seconds must fit in milliseconds), `M0-10.display`, `M0-10.app_state` (same button-region digest and recognized swipe colour), `M0-10.input_after_resume` (swipe flips colour for the next cycle without changing the tap count), `M0-10.collect` (from cycle 2: the previous checkpoint is retired with artifacts and backing removed). The run stops at the first failed cycle. |
| Teardown | `teardown.fork_delete`/`teardown.snapshot_delete` (only for leftovers from an interrupted fork step), `teardown.stop`, `teardown.checkpoint_delete` (retained checkpoint retired with a cleanup receipt) or `teardown.delete_admitted`, `teardown.deleted`, `teardown.leaks` (no runtime process (in the operation's helper cgroup, or a `jailer`/`firecracker` naming the operation; the observer and its ancestors are excluded), persistent work path, cgroup, network namespace or host ADB listener for any operation the run observed: each machine's creation operation and every runtime (current) operation seen after create, start and each resume) |

For each typed Android action, retain the current start operation ID
from the verified machine inventory. Use the fork's own start after
restore and use the new source start after each restart or resume.
A missing or malformed expected start prevents submission. If admission
names another start, fail the action even if later reads agree with that
admission. The expected start is local evidence and stays off the wire.

Both M6-02 refusal checks require an on-time read of the completed guest
operation matching the admission and command digest. The guest must return
exit code 1, empty stdout and stderr, and no error, timeout, cancellation
or truncation. Admission errors such as a busy machine, exhausted quota
or an invalid request fail these checks.

For M6-05, require one complete `ss -H -ltn` table from each of the host
and guest. Each row needs the LISTEN state, both queues and both numeric
or wildcard endpoints. The host may report an empty table. The guest
must show both ADB ports on IPv4 loopback. Treat warnings, malformed rows,
duplicate tables and oversized captures as failed evidence. Record the
observer hash and effective guest agent revision before the run. Keep
process command lines and raw diagnostics out of the report.

With an `m6_04` block, the M6-04 steps below are added to this sequence.

The fork happens while the source is stopped, so only one Android runtime needs
compute at a time. This keeps the run inside the reviewed managed resource
contract (`scripts/lab/android_managed_contract.py`). Running cycles before the
fork would need capacity for a third runtime.

Known limits of the evidence. Record these in the report; do not paper over them:

- The probe has no editable field, so the run verifies only the guest's
  explicit no-editor refusal. The [Chromium test](../android-managed-text.md#literal-text-in-chromium-on-26-december)
  verifies submission against simulated replies. For positive delivery,
  retain an installed browser receipt with the focused package, helper pin,
  display epoch, matching submitted and observed probe hashes and exactly
  one occurrence after replay of the same operation. That proof remains open.
- The Binder and display checks rely on the guest's typed staged readiness
  (`android_observe`), which runs the product's fixed probes. There is no
  separate Binder service call.
- Public ADB reachability is tested only from the driver's vantage point and only
  for the configured targets.
- This drill exercises the signed native RFB viewer. Apply the
  [beta viewer acceptance criteria](#beta-viewer-acceptance) before closing M6-02.
  Use an acceptance driver and control plane from the same revision.
  The driver compares all nine template statements before creation.
  Mixing the earlier eight-statement version with this version in either
  direction fails `M6-05.limitations`. Keep the original result intact.
- `M6-05.privilege_inside_microvm` is a node-side observation at one moment of the
  negative step. It shows where the privileged container runs; it is not a VMM
  escape test, and a host container runtime used for an unrelated purpose fails it
  by design: the managed node runs Docker only inside guests.
- The Java probe checks activity RAM on every warm resume and package
  retention across cold restart and fork. To check durable app records,
  include the optional `m6_04` block.

## Beta viewer acceptance

On 26 December 2026 the owner allowed the existing signed RFB viewer for
beta subject to installed acceptance. Verify `android-rfb3.8-raw-v1` in
portrait and `android-rfb3.8-raw-landscape-v1` in landscape.
M6-02 does not require scrcpy. Keep the following evidence with the
installed candidate, browser version, host profile and run identifiers.

- On the managed device, verify the first complete frame, both orientations,
  visible tap and swipe effects and native screenshot through the installed
  browser. Retain the separate focused text receipt described above.
- Use the installed [graphics measurements](#reading-the-m6-04-measurements)
  with the same candidate. Report frame intervals, swipe-to-frame delays
  and observed viewer rate. For consecutive complete frames in one continuous
  window, divide the number of intervals by their elapsed seconds. Record
  the frame count and duration. Exclude gaps between scripts or connections.
  Application FPS remains unknown. The native driver requires fresh coverage
  of every pixel for each full-frame request. Overlapping rectangles count
  once. A missing region still contains old pixels and cannot finish a
  measurement until the remaining update arrives. Record an interrupted
  or timed-out request as incomplete and exclude it from the frame count.
- Review whether the observed delays allow the tested interactions. Record
  the result and any missed actions or timeouts. There is no automatic
  performance threshold. A first frame alone leaves acceptance open.
- Confirm the [documented limits](../android-limitations-and-fork.md#limitations-block-m6-05)
  accompany the result. Each connection waits at least two seconds between
  captures and delivery can take longer. Audio, clipboard and multi-touch
  are unavailable. Managed text uses a separate action. Raw ADB stays denied.

## M6-04 steps (optional `m6_04` block)

These steps run only when the config has an `m6_04` block. They are added to
the sequence above, and the tracker tasks then include M6-04. The block names
one or more **app sets** and selects one per run. The driver reads and
hash-checks only the APKs of the selected set, but it checks the shape of every
set (absolute paths, SHA-256 pins). The supported set is an owner decision; see
[sample apps](../android-sample-apps.md) for the proposal. App kinds:

- `durable`: one of the known AC durable screen v1 fixtures
  (`com.agentscloud.kotlindurable`, `com.agentscloud.jnidurable`). Any other
  package is refused at config load.
- `abi_refused`: an APK with no x86_64 native code. It must be refused before
  installation.

| Step | Assertions (report `id`) |
|---|---|
| App set (after the negative checks; source) | For each `durable` app: `M6-04.app.NAME.apk_upload`/`.apk_install` (installed hash and package equal the pin), `.list`, `.launch`, `.viewer`, `.fresh_record` (a fresh install shows state `none`), `.durable_write` (one tap on the identity band writes generation 1; the screen reads back state `ok`, generation 1 and the expected check byte), `.screenshot`. A failure stops the run before stop/fork/start. For each `abi_refused` app: `M6-04.app.NAME.apk_upload`, `.abi_refused` (a typed install result with `apk_native_abi_unsupported` and the expected package. A transport failure, diagnostic text or an unknown outcome fails it), `.not_installed` (package absent from the list). These two are recorded without stopping the run. |
| Fork (inside the stop/fork/start step, on the fork) | For each durable app: `M6-04.fork.NAME.launch`, `.viewer`, `.durable_retained` (the fork shows generation 1), `.durable_write` (tap once on the fork and read generation 2 with its expected check byte), `.screenshot` on capture failure |
| Cold restart (after `M0-10.cold_package_retained`) | For each durable app: `M6-04.cold.NAME.launch`, `.viewer`, `.durable_retained` (the original source still shows generation 1 after the fork wrote generation 2 and the source cold booted), `.screenshot`. Then the probe is relaunched as before. |
| Graphics profile (after stop/fork/start) | `M6-04.graphics_viewer`, `M6-04.graphics_probe_visible`, `M6-04.graphics_script` (`graphics_swipes` alternating swipes on the probe, each visible within the UI timeout with the original tap count), `M6-04.graphics_cpu` (runtime helper cgroup `cpu.stat` read before and after, on the same cgroup). Measurements: `graphics_swipe_to_frame`, `graphics_frame_interval`, `graphics_node_cpu_cores`. **There is no pass line.** These values describe software rendering on this host; the reviewer reads them, and the driver judges nothing from them. |
| Concurrent viewers (before the cycles) | `M6-04.concurrent_open` and `M6-04.concurrent_same_state`, once per viewer (`concurrent_viewers` control viewers open at once, all showing the same probe state). `M6-04.concurrent_input_visible`, once per viewer (a swipe through viewer 1 shows on every viewer without changing the tap count). `M6-04.concurrent_limit_refused`: one extra attachment receives HTTP 429 with `desktop_capacity` and `scope=user`. This is recorded without stopping the run. |
| Source readback (after every requested cycle has passed, before teardown) | Once per durable app, require `M6-04.resumed.NAME.launch`, `.viewer` and `.durable_retained`. Save `screenshots/app-NAME-resumed.png`. A capture error fails `.screenshot`. |

Use an otherwise idle desktop pool. Set `concurrent_viewers` to the installed
per-user stream limit, `max(1, floor(8 × stream_shares.user_percent / 100))`.
The project limit must be higher because the pool checks project capacity
before user capacity. The defaults give two user streams and four project
streams. Only values 1 through 3 leave room for the extra probe under the
four-session limit per sign-in and machine. A ticket refusal, rate limit,
project or global refusal, or admission of the extra stream fails the assertion.
Historical clock replay still accepts four viewers for cycle timing alone.
Review the attachment refusal and all APK assertions separately.

Add this example block to the config below only after substituting the
approved set name in both places, private APK paths and SHA-256 digests
of the reviewed signed files. Each digest must be 64 lowercase hex
characters. The placeholders below cannot authorize a run.

```json
"m6_04": {
  "app_set": "REVIEWED_SET_NAME",
  "app_sets": {
    "REVIEWED_SET_NAME": [
      {"name": "kotlin-durable", "package": "com.agentscloud.kotlindurable", "kind": "durable",
       "apk": "/ABS/PRIVATE/kotlin-durable.apk", "apk_sha256": "KOTLIN_SIGNED_APK_SHA256"},
      {"name": "jni-durable", "package": "com.agentscloud.jnidurable", "kind": "durable",
       "apk": "/ABS/PRIVATE/jni-durable.apk", "apk_sha256": "JNI_SIGNED_APK_SHA256"},
      {"name": "arm-only", "package": "com.agentscloud.armonly", "kind": "abi_refused",
       "apk": "/ABS/PRIVATE/arm-only.apk", "apk_sha256": "ARM_ONLY_SIGNED_APK_SHA256"}
    ]
  },
  "graphics_swipes": 20,
  "concurrent_viewers": 2
}
```

Build and pin both durable APKs from the reviewed fixture sources. Earlier
APKs can show a readable record after a failed commit or directory sync.
A failed write stays visible across activities in the same process and
when Android restores the saved failure flag. An unsaved failure can be
lost on process death. One fully decoded `bad` screen from the expected
app fails the assertion immediately. Success still takes two matching
readings. Rebuild and sign both fixtures before the installed run.

The [fork and viewer regression cases](../reports/s31-android-fork-write-2026-12-14.md)
give the per-package generation and check bytes for comparing screenshots.
Capture the fork before its tap and again as `app-NAME-advanced.png` after
readback. Only the disposable fork receives the second tap. Keep the source
stopped until the normal fork and snapshot cleanup steps have completed.
Pending deletion blocks source restart and checkpoint cycles. Review the
teardown assertions even if the second cleanup attempt succeeds.

Leave the probe in the foreground through the final swipe. After its viewer
closes, `resumed_app_data` launches each durable app on the source without
another tap. The driver opens a 720×1280 portrait viewer and waits for two
consecutive matching readings using the UI timeout (30 seconds by default).
Compare the decoded package, state, generation and check byte with the
[expected readings](../reports/s31-android-fork-write-2026-12-14.md#final-source-readback).
A failed cycle skips this step. If a final readback fails, the overall run
fails even when every checkpoint cycle passed. Check the teardown result
separately.

Known limits of the M6-04 evidence:

- The durable checks cover a fork from a stopped source, a clean stop/start
  and one readback after the full resume sequence. They cannot establish
  the record at intermediate resumes or survival after a crash or power loss.
- `M6-04.app.*.abi_refused` needs the typed pre-install ABI refusal (audit
  slice M6-S1). Without it the assertion fails, and that failure is correct.
- The graphics profile is one script on one host. Repeat it before comparing
  hosts.
- Each app upload uses its own guest file name
  (`agents-cloud-acceptance-NAME.apk`), because guest files are never
  overwritten. The built-in probe reserves the name `probe` for its own
  upload. Both durable and ABI-refusal apps must use other names.

## Preconditions (all required; stop if any is missing)

1. **Authorization and host ownership.** You have a written run scope naming the
   node, the CP and the run window. Do not use a host reserved for another run.
   No other acceptance run holds that node's capacity.
2. **Installed product.** The CP and node run one reviewed composition with
   typed Android actions (`android-actions-v2`). Use TLS and start the CP with
   `--terminal-relay --desktop-relay --file-stream-relay` as in the
   [packaged unit](../../packaging/systemd/shapebox-control-plane.service).
   The terminal endpoint must return 403 with `raw_android_access_not_offered`
   for Android. Disabling the endpoint returns 404 and fails this check.
   Record the exact source revision and binary SHA-256s. The node is enrolled,
   qualified with the pinned Android kernel
   and candidate artifacts, and has `auto_qualification`, `runtime_reconciliation`,
   `lifecycle_reconciliation`, `exec_reconciliation`, `desktop_relay` and
   `file_stream_relay` enabled. It also supports historical checkpoint collection
   and exec retirement.
3. **Capacity.** Node capacity, project quota and qualification reserve equal the
   managed contract for the chosen cycle count
   (`python3 -c 'import android_managed_contract as c; print(c.resources(2))'` from
   `scripts/lab`). That is a project quota of 2 machines, runtime capacity for two
   shapes, and the free disk and available memory it prints. `admit()` refuses
   anything smaller.
4. **Template.** One Android template with the pinned runtime shape and an approved
   artifact policy is registered in the project. Note its ID (`shapebox user templates`).
5. **Identities.** An *operator* account with owner/admin/operator role in the
   project (control-mode desktop and Android actions need it). A *foreign* account
   that is **not** a member of that project. Each password is in its own private
   file (mode 0600) ending with a newline. Never put a password in the config, an
   argument or an environment variable.
6. **Probe APK.** The pinned ordinary-launcher probe from the reviewed acceptance
   bundle (`docs/reports/android-acceptance-bundle-feb90b5.md`), SHA-256
   `9f7b65df0bb61c78a4a0a6891d5670e1a6d56c2565e6a870bd3d8e3170a17f2b`. It must be a
   private file. Do not rebuild it: each build has its own signing identity.
7. **Node observer.** The reviewed `scripts/lab/android_acceptance_observer.py`, with
   its imports `runtime_ownership_fixture.py`, `android_persistent_acceptance.py`,
   `android_smoke.py`, `boot_smoke.py`, `checkpoint_smoke.py`, `lab_identity.py`
   and `network.py` must be [verified on the node](#verify-the-observer-stage)
   against the same revision as the driver. It runs as root (it reads the 0600 helper ownership records and the
   jailer vsock). `--workspace` is the installed helper's runtime-profile
   `workspace`: the directory that holds `fleet/<operation>/persistent-ownership`.
   For cold start, fork and restart, keep the same guest boot and container
   IDs from their first observations through readiness. An unavailable
   agent may leave IDs empty for a poll. A later change fails the phase.
   While `agents-cloud-android.service` is activating, a live 1280×720 or
   720×1280 frame counts only as `display`. The observer must see a fresh
   720×1280 frame between two reads of `ActiveState=active` and
   `Result=success`. A failed unit, a different geometry or landscape
   after startup fails the check. The original boot deadline still applies.
   Record `sha256sum` of the staged observer script. Its `cpu` verb (used only
   by the M6-04 graphics profile) reads `cpu.stat` of the runtime's helper
   cgroup after binding to the owned runtime. The node observer, ownership
   reader and driver must agree on the exact cgroup
   `/system.slice/shapebox-helper.service/persistent/<current-operation>`.
   A matching operation suffix under another service does not qualify.
   Stage the observer and driver together. For readiness, ADB exposure,
   identity and clock reads, the observer must return both `owner_operation` and
   `current_operation` for the requested runtime. A machine ID and boot ID
   can remain unchanged across resumes.
   Refresh both observer and driver pins when staging this correction.
   For M6-05, Docker must return an explicit boolean for
   `PublishAllPorts`. An enabled flag fails the exposure check. A missing
   or malformed value cannot establish that publication is disabled.
   In the guest startup and readiness paths, require one `HostConfig`
   with one explicit `PublishAllPorts: false` in the Docker inspection.
   Duplicate or case-variant keys invalidate this observation. Verify
   the effective `/usr/local/bin/guest-agent` before crediting these checks.
   The startup unit runs it with `--android-startup` and the guest service
   uses the same binary for readiness.
   The retained 26 December candidate predates this change.
   Record the full Docker container inspection byte counts before
   and after startup in the disposable run. Include trailing whitespace.
   Startup and guest readiness each allow at most 65,536 bytes.
   Treat overflow as an incomplete inspection. Retain the byte counts
   only and keep raw container configuration out of the report.

   A guest built with startup measurement support may leave a private
   diagnostic in `/run/agents-cloud-android-startup/<invocation-id>.json`.
   The two byte counts cover the complete stdout of the two existing
   container inspections around `docker start`. They include trailing
   whitespace and exclude stderr and later helper checks. The measured
   container epoch must match the text helper's first inspection after
   ADB connects. Reusing an already running container produces no pair.
   Missing systemd metadata or unavailable volatile storage can leave
   the diagnostic absent even when startup succeeds.

   The file alone precedes service exit. During the initial source's
   negative checks, after first-frame timing and before stop, the node's
   existing `privilege` observer invokes only the fixed guest command
   `/usr/local/bin/guest-agent --android-startup-observation` for these
   counts. The reader brackets the private receipt with the successful
   oneshot's unit, invocation ID, `ExecMainPID` and guest boot. Both
   narrow Docker queries must identify the same running image,
   container and epoch. The reader never starts a service or container.

   The observer verifies unchanged runtime ownership, boot, agent
   epoch and profile around the guest command. The driver matches the
   transient binding digest to its typed Android identity and the
   machine's owner and current operations. This is a consistency check
   on an independently verified installation. It cannot attest a
   compromised guest or node. Retain only the two counts from this
   diagnostic. Keep the receipt and systemd metadata inside the guest.

   Require one passing `M6-05.startup_inspection_bytes` assertion on
   the initial source alongside the privilege check. Missing, stale,
   duplicated or incomplete observations fail the run. A warm resume
   or later cold start cannot supply a missing initial measurement.
   Use a freshly reviewed guest, driver and observer together. Older
   builds cannot supply these counts retroactively. Keep the existing
   credential, wrapper, inventory and release readback checks.

   The observer compares the VMM thread IDs before and after reading
   their status. A changed set, more than 512 threads or more than 64
   helper cgroup members invalidates the sample. Matching snapshots
   cannot exclude short-lived threads between the two observations.
   The privilege check also refuses incomplete reads of a host process
   that still exists. Host process matches contain PIDs only. Keep command
   lines out of evidence. A deleted VMM executable cannot satisfy the
   Firecracker name check.
   For M6-03, verify that the Android, runtime, Docker, containerd and
   import directories are distinct and reside on the data disk on both
   the source and the fork. Require a hexadecimal Android ID on both observations.
   A missing settings value cannot establish a copy. Optional SSH host
   public keys and ADB authorization files count as absent only when a
   directory listing confirms absence. The observer uses GNU `ls` in the
   guest and Toybox `ls` inside Android. If a listing or read fails and
   absence cannot be confirmed, stop and check the observer environment.
   An empty file also fails the observation. Keep raw values out of the report.
8. **Vantage point.** The driver runs on a lab host that is *not* the node and can
   reach the CP origin and the node's addresses. Configure `external_adb_targets`
   with the node's IPv4 and IPv6 addresses on both ADB ports, for example
   `["192.0.2.10:5555", "192.0.2.10:5037", "[2001:db8::10]:5555", "[2001:db8::10]:5037"]`.
   Supply each literal address once per port. Verify both routes and
   ownership independently. A timeout, local routing error or canceled
   check is inconclusive and cannot pass. An explicit refusal alone
   cannot establish which device on the path rejected the connection.
9. **Toolchain.** Pinned Go 1.27.3 (`GOTOOLCHAIN=local`), per `docs/development.md`.
   The driver host needs no Docker.
10. **M6-04 only.** Obtain the owner-approved [sample app set](../android-sample-apps.md).
    Preserve `build-a` as historical evidence. Its durable APKs predate the
    write failure checks. Require fresh signed builds of both updated
    durable fixtures and their reviewed hashes before L15. Verify each
    private APK against the `m6_04` block and use those exact files
    throughout the run. A rebuild changes signing identity and requires
    new pins. Record the installed `stream_shares` and the
    `concurrent_viewers` value derived from it.

## Release readback before credentials

The release driver requires the launcher APK digest from the
[reviewed bundle](../reports/android-acceptance-bundle-feb90b5.md).
A matching digest in the local configuration alone is insufficient.
If the run selects M6-04, both Kotlin and JNI packages must be marked
`durable` before the driver reads credentials. This checks coverage only.
The owner still reviews the set and each fresh APK pin.

For installed credit use one clean, approved revision for the control
plane, guest build, driver and observer. Keep the prior candidate
read-only. A new review cannot change its revision. On the authorized
Linux verification host use separate private scratch and the full
[format 4 service review](release-n-lab02-install-tooling.md).
Keep the root copy unmounted with no writers and complete visibility
of loop devices. Supply independent revision, approval and replay pins.
If the review uses an external archive, repeat its
`--android-archive` and `--android-archive-sha256` options here.

```sh
umask 077
python3 -IB scripts/lab/android_release_readback.py \
  --rev "$REV" --fixture "$FIXTURE" --root "$ROOT_COPY" \
  --approval-sha256 "$APPROVAL_SHA" --replay-sha256 "$REVIEW_SHA" \
  --tools "$TOOLS" --plan-verifier "$VERIFIER" --linux-go "$LINUX_GO" \
  > "$PRIVATE/release-readback.json" &&
sha256sum "$PRIVATE/release-readback.json"
```

Stop on failure. Transfer the exact receipt privately to the vantage host.
Retain its digest independently as READBACK_SHA and the original replay
digest as REVIEW_SHA. The receipt carries `qualified=false`.

Save the exact stdout of the [independent qualification comparison](android-qualification-review.md#replay-on-the-trusted-workstation)
as a new private `qualification-review.json` on success. Use the same
service review for both receipts, including any compressed archive options.
A registration replay over loose disks has a different digest. Keep
that replay and its comparison with the archive separately. Compare the
capture and initrd hashes against independent evidence. Retain the SHA-256
of the comparison file, including its final newline, as QUALIFICATION_SHA.
Use the independently verified control-plane qualification receipt digest
as RECEIPT_SHA. Transfer only the comparison summary to the vantage host.
Do not take either expected hash from the received copy.

Before reading credentials the driver checks both pinned files, their
shared review digest, the comparison scope and the receipt digest.
Any release or qualification flag requires the complete set. Confirm that
the qualification is still current for this installation. Verify the
running control plane, effective guest boot, observer, target and
registration separately. Build metadata alone cannot
authenticate an executable. Compare the driver and wrapper hashes against
independent build records. A report without both release digests and
the four reviewed artifact hashes has no release credit. Also require
`qualification_review_sha256`, `qualification_capture_sha256`,
`qualification_receipt_sha256` and `reviewed_initrd_sha256` in the
report identity to match the independent evidence.
Compare `qualification_target_sha256` with the independently verified
[qualification target](android-qualification-review.md). The driver checks
the returned project, template, node and generation during admission and
polling. This detects a mismatch after placement. It cannot constrain
scheduling or demonstrate continued qualification. On drift the driver
stops acceptance and retains its ownership checks for cleanup. A leak
scan of the reviewed node cannot clear work seen on another target.
Reconcile all affected hosts before granting cleanup credit. The legacy
invocation without any release flags remains available for development.
Repeat the review, qualification comparison and readback for 100 cycles after the
successful two-cycle trial and separate window approval.

## Commands

The [disposable rehearsal](../../scripts/ci/release-lab-linux.sh) logs
`Disposable Android inputs` with the full revision and SHA-256 values for
the release record, control plane, guest agent, driver, observer, inventory
tool and inventory. Compare only builds of the same revision and toolchain.
A disposable key and synthetic refusal probe cannot qualify a disk or
authorize a campaign. Verify the actual installed inputs separately.

The rehearsal compares two driver builds on the same VM with fresh Go
build caches. It uses the baseline amd64 instruction set. Release mode
checks the compiler against the release builder, requires trimmed paths
and verifies the clean revision. These checks cannot authenticate a
binary. Compare the full driver digest with the independently reviewed
build before entering credentials.

Use the clean reviewed checkout on the Linux amd64 vantage host.

```sh
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOFLAGS='' GOAMD64=v1
test "$(go version)" = 'go version go1.27.3 linux/amd64' || exit 1
go test ./internal/androidacceptance ./cmd/android-acceptance ./internal/userclient
CGO_ENABLED=0 go build -mod=readonly -buildvcs=true -trimpath -o /ABS/PRIVATE/bin/android-acceptance ./cmd/android-acceptance
sha256sum /ABS/PRIVATE/bin/android-acceptance scripts/lab/android_acceptance_observer.py
```

### Verify the observer stage

From the same clean checkout use the approved full commit ID as `REV`.
The [inventory tool](../../scripts/lab/android_observer_inventory.py) reads
the eight committed Python blobs. It includes `network.py` because
`boot_smoke.py` imports it even for a networkless guest. Use a fresh
private output directory outside the checkout.

```sh
umask 077
python3 -IB scripts/lab/android_observer_inventory.py --rev "$REV" \
  > "$PRIVATE/observer-inventory.json" &&
sha256sum "$PRIVATE/observer-inventory.json" scripts/lab/android_observer_inventory.py
```

Retain both hashes independently of the transfer. Stage exactly the eight
listed files in a fresh root-owned directory on the node. Use 0400 for
the files and 0500 for the directory. Keep the verifier outside that
directory at a trusted root-owned path. Independently compare its hash
before using it. Exclude other writers and protect all ancestors through
the final observer call. Verify the stage as root before the run. Success
is silent. A mismatch, extra file or cache directory stops the run.

```sh
/usr/bin/python3 -IB /ABS/TRUSTED/android_observer_inventory.py \
  --rev "$REV" --stage /ABS/STAGED/scripts/lab \
  --inventory-sha256 "$OBSERVER_INVENTORY_SHA"
```

Obtain the node SSH host public key through the independent provisioning
channel. Verify its fingerprint and put only the approved host entry in
`/ABS/PRIVATE/node-known-hosts`. Replace the host, paths, full commit
and inventory digest literals below before hashing the wrapper. Keep the
SSH identity and host key file private and stable. The wrapper repeats
the inventory check on each connection. This checks file contents and
permissions on a trusted node. It cannot attest to a compromised host.

Create the observer wrapper. The driver runs it as `WRAPPER <verb> <args>`, with
only `PATH` and `LC_ALL` in its environment, a 60-second limit and a 512 KiB output
limit. It must be a private file. Its SHA-256 goes in the config. The driver
verifies it once and then executes only a private copy of the verified bytes
(`STATE_DIR/observer`, mode 0500), so swapping the configured file during the run
has no effect. The wrapper must therefore use absolute paths and must not locate
files relative to `$0`. Use an explicit key, because no SSH agent is passed through:

```sh
cat > /ABS/PRIVATE/android-observer <<'EOF'
#!/bin/sh
# SSH passes the command through the remote shell. Only simple observer
# arguments (verbs, flags and IDs) may cross this boundary.
for arg; do
  case "$arg" in ''|*[!A-Za-z0-9_-]*) exit 2 ;; esac
done
exec /usr/bin/ssh -F /dev/null -nT -o BatchMode=yes -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=yes -o UpdateHostKeys=no \
  -o UserKnownHostsFile=/ABS/PRIVATE/node-known-hosts -o GlobalKnownHostsFile=/dev/null \
  -i /ABS/PRIVATE/lab-node-key LAB_NODE \
  sudo -n /usr/bin/python3 -IB /ABS/TRUSTED/android_observer_inventory.py \
  --rev FULL_COMMIT --stage /ABS/STAGED/scripts/lab --inventory-sha256 INVENTORY_SHA256 \
  '&&' sudo -n /usr/bin/python3 -IB /ABS/STAGED/scripts/lab/android_acceptance_observer.py \
  --workspace /ABS/HELPER/WORKSPACE "$@"
EOF
chmod 0700 /ABS/PRIVATE/android-observer
sha256sum /ABS/PRIVATE/android-observer
```

Retain the inventory hash and verifier hash with the run evidence.
The config's `observer_sha256` authenticates the wrapper, including the
embedded inventory hash. Keep the two hashes distinct.

Write the credential-free config using the exact field names below.
Duplicate keys, case variants and unknown fields are refused, including
inside app sets. Readiness, dwell and clock tolerance must fit nonnegative
Go durations. A zero readiness timeout selects the 20-minute default.

```json
{
  "origin": "https://CP.LAB.EXAMPLE",
  "ca_file": "/ABS/PRIVATE/cp-ca.pem",
  "project": "PROJECT_ID",
  "template_id": "ANDROID_TEMPLATE_ID",
  "apk": "/ABS/PRIVATE/android-api-probe.apk",
  "apk_sha256": "9f7b65df0bb61c78a4a0a6891d5670e1a6d56c2565e6a870bd3d8e3170a17f2b",
  "cycles": 2,
  "observer": "/ABS/PRIVATE/android-observer",
  "observer_sha256": "WRAPPER_SHA256",
  "operator_email": "OPERATOR_EMAIL",
  "foreign_email": "FOREIGN_EMAIL",
  "external_adb_targets": ["NODE_V4:5555", "NODE_V4:5037", "[NODE_V6]:5555", "[NODE_V6]:5037"],
  "preview_disabled": false,
  "readiness_timeout_seconds": 1200,
  "suspend_dwell_seconds": 5,
  "clock_tolerance_ms": 5000
}
```

Set `preview_disabled` to `true` only when the CP was installed without the preview
gateway. The previews probe then accepts exactly 404 `not_found` instead of 403;
record this. Run with
the two passwords on redirected standard input (operator first, foreign second). A
terminal is refused:

```sh
cat /ABS/PRIVATE/operator-password /ABS/PRIVATE/foreign-password | \
  /ABS/PRIVATE/bin/android-acceptance \
    --release-readback /ABS/PRIVATE/release-readback.json \
    --release-readback-sha256 "$READBACK_SHA" --review-sha256 "$REVIEW_SHA" \
    --qualification-review /ABS/PRIVATE/qualification-review.json \
    --qualification-review-sha256 "$QUALIFICATION_SHA" --qualification-receipt-sha256 "$RECEIPT_SHA" \
    --config /ABS/PRIVATE/android-acceptance-2.json \
    --state-dir /ABS/PRIVATE/runs/android-2-state \
    --output /ABS/PRIVATE/runs/android-2-out
```

`--state-dir` and `--output` must not already exist. Every run gets fresh client
state and fresh evidence. For M0-10, repeat with `"cycles": 100` and new
directories. The driver has no overall deadline. Plan the 100-cycle window from
the `checkpoint_cycle` median of a successful installed 2-cycle run on the
same configuration. The two-sample median is the midpoint of the two
durations. Only cycle 2 collects an earlier checkpoint. Check the longer
sample and allow for 99 collections, setup, teardown and timing variation
before reserving a window. A failed trial or simulation cannot size it.

For M6-04, copy the two-cycle configuration to
`/ABS/PRIVATE/android-acceptance-m604.json` and add the top-level
[`m6_04` block](#m6-04-steps-optional-m6_04-block) with the approved APK
set and installed viewer limit. Use this command for the separate run or
in place of the pilot command when combining them.

```sh
cat /ABS/PRIVATE/operator-password /ABS/PRIVATE/foreign-password | \
  /ABS/PRIVATE/bin/android-acceptance \
    --release-readback /ABS/PRIVATE/release-readback.json \
    --release-readback-sha256 "$READBACK_SHA" --review-sha256 "$REVIEW_SHA" \
    --qualification-review /ABS/PRIVATE/qualification-review.json \
    --qualification-review-sha256 "$QUALIFICATION_SHA" --qualification-receipt-sha256 "$RECEIPT_SHA" \
    --config /ABS/PRIVATE/android-acceptance-m604.json \
    --state-dir /ABS/PRIVATE/runs/android-m604-state \
    --output /ABS/PRIVATE/runs/android-m604-out
```

Record the run ID against each gate it covers. A passing 100-cycle run
without `m6_04` checks the probe on each resume and leaves M6-04 open.
For M6-04, review the complete passing run, including the sample app
assertions, graphics measurements, viewer checks, final source readback
and cleanup. A combined pilot still contributes only two cycles.

## Expected output

On success, exit status 0 and one line:

```text
run android-accept-XXXXXXXXXXXX passed=true assertions=N failures=0 cycles=2 report=/ABS/PRIVATE/runs/android-2-out/report.json
```

On failure, exit status 1, `android-acceptance: acceptance failed; see report failures`,
and the same files. The output directory contains:

- `report.json`: run identity (origin, project, template, machine/fork/snapshot
  IDs, node, APK/observer pins, driver VCS revision), every assertion with its
  observed value and time, staged readiness timings per phase (`cold`, `fork`,
  `cold_restart`), per-cycle suspend/dwell/resume/verify/collect and total seconds, clock samples and skew,
  measurements, skipped steps, failures in order, and the teardown result.
- `report.md`: the "Runtime and correctness results", staged readiness,
  "Measurements" and "Failure analysis and cleanup" sections of
  `docs/lab-qualification-report-template.md`, already filled. The gate decision
  is left as **not assessed** for the reviewer.
- `screenshots/*.png`: native frames of the probe (cold first frame, before and
  after input). With `m6_04`, also each durable app when fresh, after the
  write, before and after the fork write, after cold restart and after the
  final warm resume. Their SHA-256s are in the report.

Before issuing a pass, the driver checks that assertion times never
decrease and fall within the run, from setup through the final leak check.
Equal timestamps are allowed. Each checkpoint assertion must carry its
cycle number, even if a duplicate appears among setup or teardown records.

Measurements, which fill the M0-11 Android baseline gaps when reviewed:
`android_boot_completed` (admission → first node observation past the `android`
stage, i.e. `sys.boot_completed`), `android_ready`, `android_api_describe`,
`android_first_frame` (time to first frame), `android_cold_restart_ready`,
`checkpoint_suspend`, `checkpoint_resume`, `checkpoint_resume_to_frame`,
`checkpoint_collect`, `checkpoint_cycle`, `fork_restore_running`, and with `m6_04` also
`graphics_swipe_to_frame`, `graphics_frame_interval`,
`graphics_node_cpu_cores` and `concurrent_swipe_to_all_confirmed`.
Each has min/median/max. p95 is
given only with at least 20 samples. All values come from a single run on a
single host, and the report must say so.

### Reading the checkpoint cycle measurement

`total_seconds` runs from just before the suspend request through the
last input check and any collection. It includes the measured suspended
wait (`dwell_seconds`). Resume-to-frame overlaps verification, so adding
that measurement again would overstate elapsed time. Only successful
cycles contribute to `checkpoint_cycle`. For an even sample count this
metric averages the middle two sorted values. Existing metrics retain
their nearest-rank convention. Older reports lack the cycle totals.

### Reading the M6-04 measurements

- Swipe latency starts before the paced drag and ends at the first of two
  matching frames. Frame intervals cover only consecutive reads after the
  same drag. Each row of `graphics_windows` in the JSON report and the
  RFB viewer windows table covers one successful solo drag. It counts
  complete reads from the first frame after the drag through the second
  consecutive matching frame. Divide `frames - 1` by `elapsed_seconds`
  to reproduce `viewer_fps`. Failed drags can contribute raw intervals
  but have no completed window. Concurrent viewers have separate metrics.
  Application FPS remains unknown.
- The CPU window opens after the initial probe state settles and closes
  after the final swipe. The node observer samples the runtime cgroup on
  either side of the script, so observer communication can add overhead.
- With all configured viewers open, the driver swipes through viewer 1.
  It reads each viewer in order, without poll sleeps, until two consecutive
  frames show the expected colour and unchanged tap count. Each viewer
  gets its own UI timeout. The single elapsed sample includes the drag
  and all sequential reads. Record the viewer count with it. An incomplete
  confirmation fails the step and produces no sample.

Keep [older measurement windows](../reports/s31-android-graphics-2026-12-14.md)
separate when comparing results. No performance threshold has been set.

## Failure handling and cleanup

- **Never re-run over a failed run's state.** Start a new run with new directories.
  Do not reuse request names, and do not edit the report.
- Teardown uses only typed product paths. It stops the source. If a checkpoint is
  retained it uses `checkpoint-delete` (requiring a cleanup receipt with artifacts
  removed), otherwise `delete`. It waits for `deleted` and then runs the observer's
  `leaks` check over every observed operation. Failed teardown can mean missing
  evidence or remaining resources. Check `report.json` → `teardown`, the failed
  assertion and current state. For leftovers use `shapebox user stop|delete|checkpoint-delete
  --project PROJECT --machine MACHINE --request NEW_NAME` as the operator, and the
  snapshot with `shapebox user snapshot-delete`. Do not remove host paths, cgroups,
  namespaces or processes by hand. If the leak check still reports leftovers after
  typed cleanup, escalate through the relevant retained-cleanup runbook.
- `--keep-on-failure` skips teardown after a failed step, so the machine stays
  available for investigation. The report records `teardown.retained=true`. Clean up
  with the typed commands above once the investigation is finished.
- A failed checkpoint state (`aborted`, `resume_retryable`, `resume_recovering`,
  `transition_*`) stops the run at once. Follow
  `docs/runbooks/checkpoint-resume-diagnostics.md`. Do not resume by hand inside the
  same run.

## Evidence handling

- The output directory holds identifiers, digests, timings and probe screenshots
  only. It holds no passwords, cookies, CSRF tokens, desktop tickets or raw device
  identifiers: the observer prints only SHA-256 digests of the machine-id, hostname,
  SSH host keys, ANDROID_ID and ADB keys. Review it, then copy `report.md` into a
  dated `docs/reports/YYYY-MM-DD-android-managed-acceptance-*.md`. Add the
  compatibility fingerprint (exact revisions, binary/observer/APK hashes, kernel and
  image pins, host facts) and the reviewer's gate decision. Commit
  `report.json`/screenshots under `docs/reports/evidence/` only after review.
- The state directory holds private client sessions. The driver attempts
  logout for each acquired session before writing reports, including when
  cancellation interrupts a run. Require both `logout_operator` and
  `logout_foreign` to pass. Each needs HTTP 204 and local invalidation.
  On setup failure there may be no report. If login or cleanup is uncertain,
  preserve the private state, reconcile both sessions with the administrator
  and confirm revocation or expiry before removing the state directory.
  Never commit or share it. Deleting a file cannot revoke a remote session.
- Record every failed run with its report. Do not report only the last passing run
  (template: "do not hide initial failures").
- Tracker updates (M6-01 to M6-05, M0-10, M0-11) are made by the coordinator from
  the reviewed report, not by the driver.

## Local validation (no lab)

```sh
export GOTOOLCHAIN=local
go test -race ./internal/androidacceptance ./cmd/android-acceptance ./internal/userclient
go test ./internal/androidruntime -run TestADBReferencesAreGuestSideOnly
(cd scripts/lab && python3 -m unittest -v test_android_acceptance_observer.py test_android_observer_inventory.py test_build_android_sample_apks.py)
```

The driver tests run the full sequence against fakes.
`TestTemplateLimitationsBeforeAdmission` changes the acceptance label,
Play Store, Play Integrity, network mode, ABI refusal, disclosure text or
version. A mismatch must fail before creation and leave the acceptance
label out of the report identity. Matching the decoded fields does not
prove installed isolation or qualify a template.

`TestEveryAssertionFailsClosed`
breaks each assertion on its own and requires that exact assertion to be recorded
as failed, the run to fail, and teardown to run. `TestEveryAssertionHasAFailureCase`
fails if a new assertion has no failure case. `TestHundredCyclesClaimsM010AndReportsP95`
covers the 100-cycle report. `TestM604EveryAssertionFailsClosed` and
`TestM604EveryAssertionHasAFailureCase` do the same for every M6-04 assertion,
and the durable-screen locator has its own tests. Component tests cover the RFB client (handshake,
geometry and pixel-format refusal, input bounds), the exposure verdict (each
violation), the strict observer envelope, and typed-result validation. None of
these are runtime evidence.

On 14 December the previous observer looked for the retired helper unit.
With the current service name, the synthetic leak scan missed a process
and the CPU reading used the wrong path. The Go consumer also accepted
a different service with the expected operation suffix. All three checks
now use the current helper path. Twenty Python observer tests passed.
With Python 3 available, `TestPythonObserverHelperCgroup` sent synthetic
process and CPU evidence from the Python fixtures through the Go observer
and privilege verdict. The guest container name remains unchanged.

### Cycle completion

Compare the button SHA-256 values in `M6-02.input.probe_visible` and
`M0-10.cold.probe_visible`. Both should show the original untapped image.
The two `.tap` assertions must show a different, matching pair of digests.
On each launch, require `swipe left button <digest>` in the
`.swipe_left` observation. Compare it with the tapped digest before
checking the right swipe's `.button_retained`. Older direction-only
observations cannot establish retention during the left swipe.
Each `M0-10.app_state` assertion must retain that second digest.

A passing report must have no skipped steps. If the dwell is interrupted,
preserve the `M0-10.dwell` failure with its cycle number and cause. Verify
teardown separately and investigate the interrupted cycle before retrying.

The driver compares settled button pixels and samples the swipe colour.
It does not read the number from the text or establish process continuity
from pixels alone. A rendering change can also cause a mismatch.

Warm resume requires the complete Android binding to stay unchanged.
A new guest agent epoch or a different profile fails `M0-10.same_incarnation`
even if the activity looks identical. The
[simulation](../../internal/androidacceptance/driver_test.go) checks these
cases with generated frames and typed responses. Installed evidence still
requires a run against the real guest and viewer.

The driver checks each probe frame's local receipt time against the start
and end of its viewer read. Both consecutive frames used to establish a
settled state must pass this check before and after the swipe. This checks
viewer receipt timing only. It cannot establish when Android rendered the
pixels.

A settled swipe frame must show the expected new colour and retain the
button-region digest observed before suspension. If the swipe also changes
the tap count, the driver fails `M0-10.input_after_resume` and stops the
cycles. The changed count cannot become the next cycle's expected state.

Before reporting success, the driver checks the sequence against the
requested count. Each cycle needs a distinct checkpoint ID, clock sample,
successful status and ordered assertions. A 100-cycle run must include
100 suspend, resume and resume-to-frame samples and 99 collections.
Collection starts in cycle 2. The interval from the suspend assertion
to the collection assertion must cover the measured dwell, resume and
verification times. The collection timer ends after its assertion.
Suspend, resume and collection durations must
match their per-cycle entries. Each resume-to-frame duration must be at
least the time to observe the machine running in that cycle. The frame must
arrive by the app state assertion for that cycle. Teardown must have
completed successfully.
The driver records the start admission before polling. A cold restart
keeps the original disk owner and advances the machine generation with a
fresh operation and assignment. The running inventory must match that
admission, including the assignment epoch and admitted node generation.

In `identity`, find `source_create_operation_id`, `fork_restore_operation_id`
and `cold_restart_operation_id`. Each must occur once in `teardown.operations`,
in that order, followed by every cycle's distinct `resume_operation_id` in
cycle order. Polling can also observe other runtime operations. The
observer must echo the entire requested list in order, including those
additional operations. The driver compares this echo before issuing a
verdict. After the final cycle the report must show checkpoint retirement
followed by a clean leak scan.
See the [cleanup regressions](../reports/s31-android-fork-write-2026-12-14.md#resume-operations-and-final-cleanup).
A final consistency failure appears under `checkpoint_cycles` in the
failure list. The [offline rehearsal](../reports/m0-10-checkpoint-identity-2026-12-14.md#cycle-completion-and-input-continuity)
covers simulated reports only.

### Reviewing the clock readings

Check `clock_tolerance_ms` in the report against the approved configuration.
Zero or omission in the configuration selects the 5,000 ms default. Negative
values and values that would overflow a Go duration are refused.

Each successful cycle records `source_runtime_sha256` for the suspended
process and `resume_runtime_sha256` for its replacement. Compute these
from Go's compact JSON encoding of the validated
[`checkpoint.RuntimeIdentity`](../../internal/checkpoint/ownership.go)
without a trailing newline. Keep raw process details private. At every
suspend after the first, the driver compares the entire source exit
identity with the preceding resume receipt before continuing. This covers
the operation, command, host boot, PID, start ticks and cgroup device
and inode. The offline reviewer requires matching adjacent digests and
a fresh resume digest at each step. Compare the first source and last
resume with the original independently retained receipts. Report
consistency alone cannot authenticate them. Older reports without
these fields cannot pass the current review.

Each successful cycle records `clock_sample` for the source machine.
Check its `owner_operation` against `source_create_operation_id` and its
`current_operation` against that cycle's `resume_operation_id`. Older
samples missing either value cannot establish which runtime was measured.
Convert
`guest_unix_s` to milliseconds and compare it with the interval from
`host_before_unix_ms` to `host_after_unix_ms`. A reading inside the interval
passes. Outside it, the distance to the nearer endpoint must be at most
the tolerance. The separate `clock_skew_ms` equals guest milliseconds minus
the host midpoint rounded down. Its magnitude can exceed the tolerance
when the interval is wide.

Check the first node binding before the initial input probe. Across
successive cycles the same node reads the host clock after another
suspend and dwell. Require the next `host_before_unix_ms` to exceed the
previous `host_after_unix_ms`. Overlap, equality or regression leaves
the sequence unverified even if the operation IDs and individual skews
agree. Investigate host clock adjustments before repeating the run.
Verify dwell separately using the controller's elapsed times.

The driver repeats these checks before issuing a pass. Older version 1
reports without the sample remain readable, but the skew alone cannot
reconstruct the host interval. See the [clock tests](../reports/m0-10-checkpoint-identity-2026-12-14.md#resume-clock-evidence).

For an offline consistency check, use the original driver output (up to
8 MiB, including its final newline). Supply the digest recorded at capture,
the run and admission IDs from independent records, and the planned values
from the reviewed configuration. Use zero for omitted dwell or tolerance.

```sh
go run ./cmd/android-acceptance review-clock \
  --report-sha256 "$REPORT_SHA256" --run "$RUN_ID" \
  --machine "$MACHINE_ID" --owner "$SOURCE_CREATE_OPERATION_ID" \
  --cycles 100 --dwell-seconds 5 --tolerance-ms 5000 < "$OUTPUT/report.json"
```

The driver and reviewer require each recorded dwell to reach the configured
minimum (five seconds by default). The interval between the suspend
and resume assertions must contain the entire measured dwell. The cycle
must still leave time for verification and collection after the resume
assertion. Both comparisons allow one nanosecond for rounding. A sequence
of identical assertion timestamps cannot establish the dwell.
Negative or overflowing dwell settings
are refused. Both compare the expected tolerance and observed signed skew
in each clock assertion with the raw sample. These readings measure guest
wall time. They cannot establish guest uptime.

The reviewer checks cycle order, operation coverage, phase timing and final
cleanup assertions. It recomputes cycle, suspend, resume and collection
summaries from the individual durations. The driver also retains every
`checkpoint_resume_to_frame` value in cycle order, even above ten cycles.
The reviewer recomputes that summary and checks each frame against the
resume duration and the time available in its cycle. The final input and
collection assertions must fall within one cycle duration of the suspend
assertion. Reports missing individual frame times cannot pass this review.

Both the driver and offline reviewer compare the recorded observations
with the pass verdict. Check `apk_sha256` against the separately reviewed
probe bytes. The report must match that digest at upload and installation,
list the exact probe package and launch its activity before initial input.
After the new boot, the package must still be listed and its activity
must launch before cold input. Additional apps may appear in the sorted
list. Internal agreement alone cannot establish that the APK was approved.

Each cycle must report suspension, warm resume,
Binder and display readiness on the cold boot, a 720x1280 frame and
no ADB exposure findings. The boot ID and container epoch must remain
constant and the agent and profile comparisons must pass. From cycle
two onward the previous checkpoint must be retired.

A recorded source stop must precede checkpoint retirement and report
`stopped`. A source already deleted must have the matching cleanup
receipt assertion and no stop attempt. Both paths require a retired
checkpoint and an empty leak scan that echoes the full operation list,
including transient runtimes.

Review the M6-04 app assertions separately. The clock reviewer checks
the cycle sequence and its viewer baseline. It cannot certify the app
set. For each ABI refusal, check the typed refusal and the subsequent
`.not_installed` package-list result for the same app.

The reviewer cannot replay the observer scan. A two-cycle pilot
reports `m0_10_count_met=false`. Even a consistent 100-cycle report yields
`installed_acceptance=false` because this check alone cannot establish
installed provenance or qualify the guest.

### Checkpoint receipt validation

For every cycle, the driver checks the suspend receipt against the admitted
source, including project, machine, node, current operation, assignment,
generation and guest boot. The resume must carry that manifest digest and a
valid runtime receipt matching the new assignment and current operation.
Node readiness must name the same machine, guest boot and Android container.
Collection binds the previous checkpoint to the current successor. Teardown
requires a cleanup receipt covering every verified suspension, including
checkpoints already collected and any predecessor still awaiting collection.
The cleanup command lists checkpoint IDs in sorted order. Each manifest
digest must match the one recorded at suspension. An omitted, changed or
additional entry prevents cleanup confirmation.
State labels or removal flags alone cannot pass these checks.

The driver compares the assignment epoch and node generation against
machine inventory at suspend and resume. Both v5 resume commands must be
valid and have the same digest. The driver pins the verified suspend
manifest for collection and final cleanup. If suspension supplied no
trustworthy digest, cleanup can still run but remains unverified.

If a cold restart repeats the original guest boot identity, stop before
relaunching the probe. After a warm resume, stop at the first failed
readiness, incarnation, ADB exposure or clock check. Do not send further
viewer input or collect the previous checkpoint in that cycle. Preserve
the failed assertion. Normal teardown still runs unless the explicit
retention option applies. Investigate before starting another run.

### Verifying source deletion

For both a new deletion and a source already reported as deleted, check
that `desired_state` and `observed_state` both say `deleted`. The machine,
project, node and creation operation must match the original admission.
The [inventory view](../../migrations/0014_machine_incarnations.sql) marks
deleted rows as `runtime_current=true`. The driver rejects a false or
missing flag for either the source or the fork. This flag follows the view's definition and does not prove freshness.
For both machines require an explicit `checkpoint_held=false` and a
single matching inventory row. A held reservation, missing flag on a
deleted row or contradictory response prevents cleanup confirmation.

If a checkpoint was retained, its retired record must include a valid
cleanup receipt covering the original manifest pin. This Android run
requires the original creation operation to remain the disk owner through
restart and warm resume. The disk owner, lifecycle operation and current
operation must match the
[cleanup command](../../internal/machines/checkpoint_cleanup.go).
If the source already reports deletion, the driver skips further stop
and delete requests. The leak scan still covers the runtime seen on that
last read. Investigate missing evidence even if the scan is clean.

The [synthetic tests](../../internal/androidacceptance/checkpoint_evidence_test.go)
reject a final `running/deleted` state after all 100 cycles pass and cover
already-deleted sources with and without a retained checkpoint. M0-10
remains open pending a 100-cycle run on installed Android and investigation
of any unexplained failures.

### Snapshot identity and cleanup

Before M6-03, the first stop receipt must name the source machine,
node and original start operation and include the startup command
digest. The inventory row must retain the admitted assignment,
assignment epoch, generation, node and operation IDs. Require
`desired_state` and `observed_state` both set to `stopped`,
`runtime_current: true`, `checkpoint_held: false` and the stop
operation ID from that receipt. Any mismatch fails `M6-01.stop`
before a snapshot request. Normal teardown still runs.

For M6-03 the driver checks the capture against that stopped runtime
and the startup command digest in the stop receipt. This is the first
stop of a fresh machine, so the disk owner and current operation must
both be the creation operation. The driver pins the snapshot creation
command before polling. A ready manifest must describe both disks, match its digest and
carry that exact command. The deleted snapshot must retain the same
command and ready manifest digest even after a source restart.

Before using a restored machine, the driver reads its project operation.
The action must be `machine.restore` and `DesiredState.target` must be the
snapshot ID. Machine inventory must link that operation to a distinct
machine with the expected template, node and first assignment. The driver
checks that assignment again at readiness, before deletion and when it
observes deletion. Avoid concurrent restores of this run's snapshot.
The operation view omits the request key, so it cannot distinguish two
otherwise valid restores of the same snapshot by that key.

If the capture response is lost or does not match the source, the driver
skips restore and snapshot deletion and reports teardown failure. An
unverified restore also blocks fork and snapshot cleanup. Reconcile the
run's saved request names, project operations and inventory before
cleaning up any remaining resources. The driver still attempts normal
teardown of its known source unless `--keep-on-failure` applies.

The [client test](../../internal/androidacceptance/fork_api_test.go)
uses a loopback HTTP fixture with the project operation wire format.
The driver tests simulate lost replies after commit, a different disk
owner, a changed deleted manifest, unrelated restores and reassignment
before cleanup. These checks cover the acceptance driver only.

Six simulated faults previously passed despite a wrong assignment epoch,
missing data disk, different manifest command, incorrect digest, other
project or deletion of another snapshot. The
[driver tests](../../internal/androidacceptance/driver_test.go) now reject
all six. The [store test](../../internal/machines/snapshot_integration_test.go)
passed three race-enabled PostgreSQL runs checking stopped inventory and
deleted capture identity. It exercises database records with a simulated
node. Verifying the writable mounts and actual app data still requires
the installed fork drill.


### Live writable mounts in the fork drill

Stage the matching observer and driver together. Before stopping the
source and again after fork readiness, the identity observer reads guest
device and inode numbers. It checks that `/` and `/data` are filesystem
roots on distinct `/dev/vda` and `/dev/vdb` block devices. Docker must
report exactly one writable private bind from `/data/android` to `/data`.
The observer checks the container ID before any container command.
Ubuntu GNU `stat -c '%f %r %d %i'` reports the hexadecimal file mode
followed by decimal special device number, filesystem device number and
inode. Inside Android the observer uses `/system/bin/toybox stat` as UID
0, matching the [managed text probe](../../internal/androidtext/guest.go).
Its `%d %i` output must match the guest directory's decimal filesystem
device and inode. A missing container, missing tool, differing mount or
failed mount read fails the identity step.

`M6-03.source_mounts` records the directory inode.
`M6-03.fork_mounts` requires the same inode on the disk clone. Device
numbers are checked independently on each boot. Matching inode numbers
cannot establish that file contents survived. Keep the existing package,
Android identifier and optional M6-04 durable app checks separate. These
checks use simulated devices and containers in local tests. The installed
drill still needs to verify both stat implementations and actual data.

For both live and archived reports, check every resume and input against
the cold button digest and the expected swipe direction. Preserve M6-04
alternation and each concurrent viewer’s ordinal and input count. A valid
aggregate cannot replace missing or inconsistent viewer evidence.
