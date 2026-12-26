# Android ADB exposure, limitations and fork disclosure

This change covers the source-level parts of tracker items M6-05 (ADB exposure, raw ADB permission, ARM/Google limitations, promotion) and M6-03 (snapshot/fork coverage of `/data/android` and every writable mount, fork disclosure). It is source and local-test evidence only. **Managed-device runtime acceptance for both items is still open**: nothing here has run on a managed Firecracker Android node.

## ADB exposure (M6-05)

The fixed profile publishes exactly one Docker port: container `5555/tcp` on guest loopback `127.0.0.1:5555`. The guest ADB server listens on `127.0.0.1:5037`. Shared helpers in `internal/androidruntime/exposure.go` now back both startup and readiness:

- `ValidPortBindings` checks the configured `HostConfig.PortBindings`. It must hold exactly one key, `5555/tcp`, with exactly one binding to `127.0.0.1:5555`. It refuses wildcard (`""`, `0.0.0.0`), IPv6 (`::`, `::1`), dual-stack, ephemeral and other host ports, UDP, `5037/tcp`, and any extra container port.
- `ValidRuntimePorts` checks Docker's live `NetworkSettings.Ports`. It ignores image-exposed ports that have no host binding. Any actual host binding other than the single loopback ADB publication is refused, and a running container must report that publication. Startup (`validContainer`) and readiness both use this check.
- `ADBListeners` parses `ss -H -ltn`, which shows listening sockets, not just what Docker was asked to publish. Any listener on 5555 or 5037 must be exactly `127.0.0.1`. Wildcard IPv4, `*`, `[::]`, `[::1]`, IPv4-mapped, interface-scoped, other loopback or guest addresses, and unparseable rows all fail closed. Listeners on unrelated ports are outside this policy, so a user process listening elsewhere does not mark the device unready.
- Readiness (`androidLoopback`) also refuses `PublishAllPorts` and any network mode other than `bridge`.
- Startup still requires the existing iptables/ip6tables `INPUT` drops for 5037/5555 and the IPv4 `DOCKER-USER` drop for 5555 before it lists images or does any container work. New tests prove that if a rule is missing and inserting it is refused, startup stops at `firewall_input`/`firewall_forward` and makes no Docker call. Readiness does not re-observe iptables; that check is still a startup check only, and this change adds no new runtime commands.

### No raw ADB route; raw ADB requires a stronger role

No control-plane or node route forwards ADB. `TestADBReferencesAreGuestSideOnly` scans every non-test Go file under `internal/` and `cmd/`. Only `internal/androidruntime` (guest startup) and `internal/guestprotocol` (guest agent) may name ports 5555/5037, `/usr/bin/adb` or ADB forwarding verbs. The Android HTTP router handles only `android/actions`, and the bounded `androidops` actions (describe, orientation, text, list, logcat, launch, uninstall, install) accept no argv, shell, ADB options or transport.

Before this change, the generic guest routes (exec, guest files, PTY terminals and HTTP previews) were open to the ordinary control role (owner/admin/operator) on Android machines too. Inside the guest each of them reaches root, the loopback ADB server and Docker, so they amounted to raw ADB at the control role. They are now refused at admission for any machine whose template has the Android runtime shape or whose artifacts carry the Android kernel: `machines.ErrRawAndroidAccess` → HTTP 403 `raw_android_access_not_offered`. The PostgreSQL test shows that each refusal leaves no durable row. Bounded Android actions, the Android viewer and APK file streaming (confined beneath the file-stream workspace) are unchanged.

**Decision:** raw ADB is not offered, and this change builds no tunnel. If it is ever added, it must be a separate private, session-scoped capability that requires a role stronger than control. It must never be reached through the generic guest routes. The limitations block reports `raw_adb: false` and `adb_exposure: "guest_loopback_only"`.

## Limitations block (M6-05)

Template discovery (`GET /v1/projects/{project}/machine-templates`) adds an `android` object to every template with the Android runtime shape. It has four parts:

- `limitations`: `version`, `native_abis: ["x86_64"]`, `arm_translation: false`, `google_play_services: false`, `play_store: false`, `play_integrity: false`, `rendering: "software"`, `gpu_acceleration: false`, a fixed 720×1280 display (`display_resizable: false`, portrait/landscape rotation only), `raw_adb: false`, `adb_exposure`, `guest_network: "isolated_no_nic"`, `audio: false`, `camera: false`, `sensors: false`, `preinstall_abi_refusal: "apk_native_abi_unsupported"`, `runtime_acceptance: "pending"`, plus human-readable `statements`.
- `snapshot_disks` and `writable_mounts` (see below).
- `fork_disclosure` (see below).

Each statement is checked against the code it describes (`TestAndroidLimitationsMatchPreinstallCheck`, `internal/machines`):

| Statement | What the code does |
| --- | --- |
| x86_64 only, ARM-only APKs refused before install | `native_abis` equals `androidops.SupportedNativeABI`; the guest refuses with `apk_native_abi_unsupported` (see below) |
| No network | A tenant Android machine is admitted only with `isolated_no_nic` (`hostruntime.validAndroidBootProfile`). That function's one other mode, `restricted_ipv4_egress`, is reserved for the administrator's node qualification lane (`internal/hostruntime/qualification_lane.go`), which runs outside tenant limits and never hosts a tenant machine. The persistent launcher configures a Firecracker network interface only for a restricted-network runtime (`internal/hostruntime/persistent_linux.go`), so the microVM has none. Inside the guest the container's `docker0` bridge and loopback ADB exist, but nothing leaves the VM. The managed driver's `M6-05.adb_loopback_only` check fails on any guest interface other than `lo`, `docker0`, `veth*` or `br-*` |
| No audio, camera, microphone or sensors | The microVM is configured with exactly the root and data drives and the vsock control channel. Firecracker has no sound, camera, USB or sensor device model. Startup refuses a container with any `Devices` or `DeviceRequests` (`internal/androidruntime/startup.go`), so nothing is passed through. This states the device set; it is not a test of how individual apps behave without the hardware |
| No Google services, software rendering, fixed display, no raw ADB | Unchanged (see above) |
| Native RFB viewer | Each connection waits at least two seconds after decoding a frame before starting another capture. Delivery can take longer. The viewer has no audio, clipboard sharing or multi-touch. Typing uses a separate action. See the [capture loop](../internal/androiddisplay/rfb.go). |
| Runtime acceptance pending | `runtime_acceptance: "pending"` means the template has not passed a reviewed acceptance run on a managed Android node. It is a fixed source value, not a measurement, and the managed driver records it as `runtime_acceptance_label`. Only a reviewed code change after such a run may change it; there is no promotion path that reads evidence |

Non-Android templates do not carry this object. `runtime_acceptance: "pending"` is a fixed source value, not a value computed from evidence. Changing it requires a reviewed code change after managed-device acceptance. The block describes the pinned profile; it is not a qualification receipt and does not promote a template version. Template promotion still depends on the existing qualified runtime profile, artifact policy and node qualification gates. This change does not add any promotion path.

The project UI shows the statements under the template details and at the top of the Android applications panel. The statements are rendered as text only. If the block is missing, malformed or claims `raw_adb`, the panel shows "treat this template as unqualified".

## Pre-install ABI refusal (M6-05)

Before the guest sends a sealed APK to the package manager, `installSealedAPK` (`internal/guestprotocol/android_actions.go`) reads the package name and the native-library ABIs with `androidops.InspectAPK`. The ABI set comes from the archive's central directory only, by the package manager's own rule: an entry under `lib/`, at least 14 bytes long, whose last path element is a safe file name of the form `lib*.so`. The ABI is the text between `lib/` and the last slash. A known Android ABI name is reported by name. Anything else (`lib/arm64/…`, a nested `lib/x86_64/sub/…`, an empty directory) is reported as `other`, because the package manager never selects it. Directory entries, other files and `assets/` are not native libraries.

- No native libraries (ABI-neutral, for example a pure Java or Kotlin app): installed as before.
- An `x86_64` library is present: installed as before; the package manager chooses that ABI.
- Native libraries without `x86_64` (for example only `armeabi-v7a` and `arm64-v8a`, only `x86`, or only `other`): **refused**. Nothing is sent to the package manager and nothing is installed. The typed result carries `refusal: "apk_native_abi_unsupported"`, the APK's package and `apk_native_abis`, and no `installed_sha256`. An `x86`-only APK is refused because the template declares `x86_64` only; widening that needs evidence that the pinned image runs 32-bit x86 code, and a reviewed change to both the limitations and `androidops.SupportedNativeABI`.

The refusal is a completed operation, not an error, so it is never confused with a lost outcome. It is presented in three places:

- **API**: `GET .../android/actions/{id}` adds `android_refusal` (`code`, `package`, `apk_native_abis`, `supported_abis`, `installed: false`, `message`). The control plane sets it only when the recorded guest result validates against the exact typed request.
- **CLI**: `shapebox user android-install --project P --machine M --transfer-id T --request NAME` (after `shapebox user file-upload`) describes the machine, installs bound to that incarnation, prints the operation record and fails with `apk_native_abi_unsupported: <message>`. The install's admission key is derived from the request name, project, machine and upload, so after a lost reply the same command line replays the one admitted install; if the incarnation changed meanwhile the server refuses the replay as a conflict rather than installing again. That install key is a durable request identity, like a legacy `shapebox` request name: it is never collected and counts toward the project's bounded execution history ([exec request retention](exec-request-retention.md)). The describe step before it uses a fresh expiring `exec-v2-` identity, which exec retirement can collect. `shapebox user android-operation --operation ID` reads an operation the same way.
- **UI**: the Android panel shows "Install refused (apk_native_abi_unsupported): …" and never reports an install. It refuses the result if the API field and the guest result disagree.

### Checking a CLI outcome

The CLI checks the project, machine, operation, machine start and command
digest across admission and polling. It checks the guest result against
that operation and compares any API refusal with the guest's typed refusal.
An interrupted or truncated describe stops the install before submission.
For `android-install`, the result must also name the install action and the
runtime returned by describe.

If the CLI reports an unconfirmed outcome with an operation ID, read it
again with `shapebox user android-operation --project P --machine M --operation ID`
in the same session. Avoid submitting another install. A standalone read
learns the machine start and command digest from its first response. The
private command and upload descriptor remain on the server. The CLI
checks the installed digest format, while execution and recording compare
the digest with the committed upload.

Tests: committed APK fixtures (`internal/androidops/testdata/apk`, regenerated by `generate.py` and pinned by `SHA256SUMS`), the entry-name rule, the result shape and both fuzz targets (`internal/androidops`); `TestInstallSealedAPKRefusesBeforePackageManager` (`internal/guestprotocol`) shows the package manager is never reached for a refused APK; the operation read (`internal/machines`), the CLI (`cmd/shapebox`) and the panel (`android_ui_test.mjs`).

## Snapshot and fork coverage (M6-03)

`internal/androidruntime/storage_layout.go` declares the complete persistent writable mount set:

| Path | Disk | Device | Container path |
| --- | --- | --- | --- |
| `/` | root | `/dev/vda` | — |
| `/data` | data | `/dev/vdb` | — |
| `/data/android` | data | `/dev/vdb` | `/data` |

Container layers (`/data/runtime/docker`), containerd state and the import directory are directories on the data disk (`StoragePaths`), not separate mounts. A full-machine snapshot captures exactly `root` and `data` (`hostruntime.SnapshotManifest.Root/Data`). Source-level tests bind all of the following to this one table:

- The table spans exactly the snapshot disks, and `/data/android` sits on the data disk as the container's `/data`.
- The `docker create` argv carries exactly one `--mount` (this bind) and one `--publish` (loopback ADB), with no `-v`, `--volume` or `--tmpfs`.
- Startup `VerifyStorage` derives its path list and block devices from the table.
- Readiness refuses Docker `Binds`, `Tmpfs`, `VolumesFrom`, extra or anonymous volumes, or a moved bind target. The existing mountinfo checks still refuse persistent writable mounts outside the root/data devices.

**Admission:** `guestprotocol.AndroidProfile` accepts an optional `writable_mounts` declaration. `Valid()` (and therefore the guest agent's strict profile loader) refuses any profile whose declared set is not exactly the table. That includes a third disk, a device that does not match its disk, data-disk paths outside `/data`, root-disk submounts, unclean paths, extra container binds, and missing or empty sets. A valid explicit declaration hashes the same as its absence, so the pinned image profile and the host's `AndroidGuestProfileSHA256` binding are unchanged. Unknown storage fields are still refused by `DisallowUnknownFields`.

### Fork disclosure

A fork (snapshot or publication restore) copies the root and data disks byte for byte. The restore response (`POST .../snapshots/{id}/restore`, `POST .../publications/{id}/restore`) includes `fork_disclosure`; for Android templates it is the Android disclosure below. Linux templates carry their own disclosure, described in [What a fork copies and what it resets](fork-semantics.md). The same disclosure appears in template discovery (in the `android` block and, on newer servers, as the template's top-level `fork_disclosure`), as **Fork disclosure** on snapshot and publication rows in the recovery UI, in the post-restore message, on the `shapebox` restore commands and in the Android panel:

- **Copied:** Android user data, installed apps and app data, Android device identifiers (for example ANDROID_ID/SSAID and app-generated install IDs), signed-in accounts and app credentials/tokens, Android keystore keys, ADB keys, and container/Docker identity.
- **Reset:** only the Linux guest's platform identity: machine-id, hostname, D-Bus machine-id, systemd random seed and SSH host keys (`guestbootstrap.ResetIdentity`).

A fork and its source can therefore present as the same Android device and share app sessions. The disclosure is read after the restore commits. If that read fails, the API returns an error and does not report the restore as accepted. Retrying with the same key replays the admitted machine together with its disclosure.

## Validation

See the PR description for exact commands and results. Coverage includes:

- native Go tests for `androidruntime`, `guestprotocol`, `machines` and `httpapi`;
- Linux ARM64 test binaries for `androidruntime` and the Android/ADB selection of `guestprotocol`, run in a disposable read-only, network-less, non-root Debian container;
- PostgreSQL 16 integration tests, including the raw-access refusals, the template discovery block and the HTTP restore disclosure;
- Node tests for `android_ui_test.mjs`.

## Still required (runtime acceptance)

- On a managed Android node: capture `docker inspect` and `ss -H -ltn` and confirm that live `NetworkSettings.Ports` reports exactly the loopback publication and that readiness reaches `ready` with the stricter checks. Confirm that no ADB port is reachable from outside the guest (IPv4 and IPv6) and that the iptables rules are present.
- Confirm that generic exec, file, terminal and preview requests return 403 against a real Android machine, and that bounded actions, the viewer and APK upload still work.
- Run the full snapshot → fork → boot cycle on Android. Verify that installed apps and their data survive in the fork, record which Android identifiers are copied and what the platform reset changed, and attach the evidence before any template version is promoted.
- APK install, UI automation, app persistence and repeated suspend/resume (plan §11) remain promotion prerequisites.
