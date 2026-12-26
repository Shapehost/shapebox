# Single Android API and browser lab

This fixture prepares one genuinely qualified and publicly admitted Android machine for ordinary APK and viewer acceptance. It is separate from the existing managed two/100-cycle fixture, whose six-vCPU and 20.5-GiB available-memory gates remain unchanged. It does not run checkpoints, a peer VM, raw exec installation or host ADB product operations.

Invoke the existing service-split harness with the exclusive `--android-api-config /absolute/private/config.json` option. The configuration contains exactly `candidate`, `apk`, `apk_sha256`, `kernel`, `source_commit`, and `binary_sha256` (control-plane, node-agent, guest-agent and shapebox). Paths must be canonical absolute paths; all binaries and the APK are verified against explicit hashes. There is no `cycles` or snapshot-initrd field. The harness source revision and binary source revision must be recorded separately if unchanged product binaries are reused with a newer Python fixture.

## Resource admission

The runtime keeps the approved Android shape: two vCPUs, 4096 MiB guest memory plus 2048 MiB overhead, 12288 MiB writable disks, a 12288 MiB snapshot reservation, and the existing PID limit. One runtime slot and one distinct qualification reserve each hold two vCPUs, 6144 MiB memory and 24576 MiB disk. The host policy retains a 256-MiB node limit, no node swap, one transfer slot, two GiB system reserve, 256 MiB helper reserve and 256 MiB node reserve; the runtime budget is 12 GiB.

Preflight requires four available CPUs, 14848 MiB MemAvailable and 77824 MiB free data space beyond existing immutable assets. It runs before disposable database/service setup and again before image preparation. A nominal 16-GB machine can still fail the available-memory gate; the fixture refuses to run rather than reducing the guest shape or host margin. Do not overlap network tests, image builds, qualification or unrelated workloads. The coordinator must release the prior lab lane and verify its ownership before execution.

The installer enables the existing resource envelope. Before machine creation, the fixture checks the installed helper's exact capacity, qualification reserve, policy and trust binding, and the node's identity and both relay flags. Accepted qualification must contain that same resource envelope and pinned node executable. CP capacity carries the policy hash, and the project quota permits one machine only. A second public API admission must be denied. This fixture does not change full managed acceptance requirements.

## Identity and provisioning evidence

The service-split harness initializes the isolated administrator and first project through `shapebox bootstrap` and `POST /v1/bootstrap`. The single Android path then creates an ordinary operator, viewer and foreign owner through the composed administrator APIs, grants the first two their exact project roles, and creates a separate project for the foreign owner. No authentication or membership SQL seeding is used in this path. Runtime qualification, artifact policy approval, template creation, machine admission, capacity and quota changes use existing product APIs; no assignment or qualification rows are forged. The browser's primary login is the ordinary operator, not the bootstrap administrator. These are implemented paths awaiting execution, not a claim of completed normal onboarding.

## Ordinary browser handoff

After the assigned machine reports running, the fixture opens the existing bounded parent relay and writes a 0600 `android-api-browser-connection.json` inside its private work directory. It contains the ordinary operator login and private viewer/foreign-owner test identities, origin, project/machine, APK path/hash, a one-run receipt token, required checks and completion path. Do not copy it into source, shared reports or chat. The coordinator uses the shipped browser UI and same authenticated session to connect, upload/commit/install, list and launch, and to view/control/download a native screenshot. The hold lasts at most 1200 seconds within the total fixture deadline. Connection and completion files are removed when the hold ends.

The external receipt is an explicit trusted browser-run attestation, not an automatic fixture assertion that a UI was observed. It must include all checks in `BROWSER_CHECKS`, four distinct operation IDs, transfer ID, package, installed APK hash matching the supplied APK, the exact version-2 runtime binding and a 720x1280 screenshot hash. Preserve browser traces and the PNG separately. Missing checks, wrong project/machine/token, old bindings, hash mismatch, incomplete geometry or duplicate action IDs fail closed. Required checks cover viewer input denial, foreign project/session denial and export invalidation on revocation in addition to successful APK and native viewer actions. The coordinator must perform those checks; it must not write a successful receipt merely to release the hold.

Only after successful browser receipt validation does the fixture delete its machine through the public API, wait for deleted state, verify released reservations and unchanged immutable input images. Existing outer service-split cleanup proves owned processes/cgroups are gone and preserves failure evidence according to its established rules. A failed or timed-out browser run is not accepted as complete.

## Validation

Local tests: 31 Android Python checks, 56 network checkpoint checks and eight existing runtime-installer checks pass; the full native HTTP race suite passes. An earlier filtered HTTP invocation selected zero tests and is not credited. New checks exercise exact resource boundaries, unchanged managed requirements, config pinning, exclusive parser routing, installed relay/envelope identity, public one-machine provisioning and cleanup ordering, and browser receipt rejection. Python compilation passes. This is local source validation only; no actual API machine, browser run or lab mutation has been performed by this implementation.

The fixture composes reviewed project-membership APIs and current network integration, preserving shared control-plane/node file-stream selection. Android and network AST regressions evaluate the actual control-plane arguments and node selector. Runtime product binaries must include these composed APIs; the historical `3865e04` bundle lacks membership provisioning and cannot run this expanded fixture.

## Expanded product receipt (version 2)

The current harness requires version 2. Earlier APK/viewer-only receipts remain
historical evidence and cannot pass this gate. The private handoff supplies the
exact `required_checks`, `required_operations`, fixed Unicode/percent `text_probe`,
managed IME artifact hash and `open_plan_gaps`. Every check must be explicitly
`true`; missing, false, extra or incorrectly typed fields fail closed. The receipt
is a bounded operator/browser evidence statement. Manually supplied hashes are
collector attestations, not independently verified payloads or cryptographic
proof that an app displayed text. Preserve source-bound browser/device evidence
alongside it; never manufacture completion from API admission alone.

Perform the original ordinary-login, upload/install/hash, package-list/launch,
viewer/input/export and authorization checks, then:

1. Read the bounded main log through the product panel. Record output byte count
   (at most 1024), SHA-256 and `truncated: false` without copying log text into
   the receipt. This acceptance gate requires an untruncated sample; the product
   may expose bounded truncated logs, but those do not pass this sample gate.
2. Verify the pinned managed IME is installed and selected, and that input without
   a focused field is refused. Focus an editable Android field and send the exact
   handoff text, including literal percent signs, CJK and emoji. Record submitted
   and visibly observed UTF-8 hashes, focused package, initial display epoch and
   helper APK hash. Recheck the same text operation: record that its ID is
   unchanged and the test string appears exactly once. API success alone cannot
   establish delivery or no duplication. The existing API probe APK has no
   editable field; a separately pinned focusable test app/surface is still needed.
3. Rotate portrait→landscape→portrait through the product panel. Record three
   distinct display epochs, successful ready results, separate desktop-session
   IDs and complete native frames at 1280×720 then 720×1280. Verify pointer mapping,
   stale-input refusal, pending-export invalidation and viewer rotation denial.
4. Verify the managed helper cannot be installed over or uninstalled through
   tenant package actions. Uninstall the selected probe package through the
   product API, then perform a new list operation and confirm that exact package
   is absent. Complete these steps last so earlier app checks remain possible.

`operation_ids` must contain unique IDs for `describe`, `install`, `list`,
`launch`, `logcat`, `text`, `orientation_landscape`, `orientation_portrait`,
`uninstall`, and `list_after_uninstall`. The six new actions additionally require
`product_proofs.results` entries with their exact operation ID/action, completed
status, zero exit code, false timed-out/canceled/truncated flags and the same
version-2 container binding. A pending or unknown result never passes.

The strict `product_proofs` object also contains:

- `logcat`: `bytes`, `sha256`, `truncated`.
- `text`: `helper_sha256`, `focused_package`, `submitted_sha256`,
  `observed_sha256`, `display_epoch`, `replay_operation_id`,
  `observed_occurrences` (exactly one).
- `orientation`: `initial_epoch`, and `landscape`/`portrait` frame objects each
  containing `epoch`, `ready`, `width`, `height`, `sha256`, `desktop_session_id`.
- `uninstall`: exact `package`, `absent: true`, and the new `list_operation_id`.

This expanded gate still does **not** implement or qualify the original plan's
stronger-permission private session-scoped raw ADB tunnel. Native PNG/RFB is the
beta viewer allowed on 26 December 2026. Its
[installed measurements and acceptance](runbooks/android-managed-acceptance.md#beta-viewer-acceptance)
remain open. Native
APK compatibility, app persistence/fork, resume and 100-cycle qualification also
remain separate. Capacity requirements, deadlines, existing evidence, candidate
images and runtime services are unchanged by this receipt-only update.
