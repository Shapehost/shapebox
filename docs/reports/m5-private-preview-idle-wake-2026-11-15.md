# Private-preview warm idle/wake acceptance

Status: bounded private-preview warm idle/wake acceptance **passed** at frozen source `21481528ee7b467c6415acf794925db2a5612fdd`. Run `service-split-840681c8db2b` completed in **588.277584 seconds**, with normal cleanup verified. All 25 browser checks passed across initial, suspended and wake phases; process, RAM, disk, clock and peer continuity were independently verified. [PR #112](https://github.com/ccycv/agents-cloud/pull/112) contains the fixture and the scoped authorization-error correction. Full M5 and M0–M7 remain open.

The preceding [idle policy and terminal-triggered wake report](m5-idle-wake-2026-11-15.md) establishes the separate accepted terminal, keepalive, capacity, user-suspend and maximum-runtime scope. The accepted run independently establishes the warm preview behavior described below; the earlier terminal result is separate evidence.

## Implemented fixture and acceptance boundary

The isolated `--preview-idle` mode requires a fresh managed-checkpoint installation, an explicit candidate declaring `preview_ports: [8080]`, and the pinned snapshot initrd. It excludes the other idle and ACK fault modes. The installer binds the declared port and node preview relay before installation; no installed configuration is edited afterward. The no-NIC guest reaches the preview application through the signed helper, fixed vsock transport and declared guest-loopback port.

The fixture starts the lab HTTP/WebSocket application exactly once in each of two guests. It records the application's PID, process start ticks, boot ID and HTTP marker through authenticated guest execution. The existing managed-checkpoint fixture independently retains its RAM-only counter process, both disk markers, clock brackets, source/successor ownership and typed-cleanup assertions.

Three private browser handoffs separate the evidence:

1. **Initial:** render the application, establish a passive WebSocket, retain an unused old bootstrap ticket privately, and inspect desktop/mobile behavior.
2. **Suspended:** after a real 60-second idle policy and automatic checkpoint, reject the old stream, route ticket, still-unexpired preview cookie, bootstrap ticket, viewer request and foreign-project request. The harness independently requires the machine to remain suspended with the same checkpoint before allowing the next handoff.
3. **Wake:** the actual dashboard preview action issues a new stable request key, receives the shared resume operation, passively waits for running state, and retries the same key. A new route and bootstrap establish current-generation HTTP/WebSocket access. Old route and cookie authority must still be refused before any revocation can obscure the result.

After the natural idle and negative phases, the fixture disables the idle policy while suspended to prevent a second automatic suspension during the bounded human browser inspection. This does not synthesize activity, alter clocks, change suspension reason or bypass resume authority. The wake result is checked against the actual checkpoint resume operation. Guest execution then verifies the original application process and marker, peer process, RAM counter and disks; it never restarts the application to imitate continuity.

A RAM resume may preserve the guest boot and agent epoch. Fresh authority means the correct current machine generation, assignment, start operation, route and attachment; it does not mean inventing a different guest epoch.

## WebSocket and browser proof controls

The existing lab `/ws` endpoint keeps its original two-minute/64-frame behavior. Only this fixture passes `--idle-ws-lifetime=600s`, enabling a separate `/idle-ws` endpoint with at most 128 text frames of at most 1 KiB. No production transport limit changes.

The browser sends a passive echo every five seconds without using an activity-report API. Its lifetime is bounded to 480 seconds; the driver requires old-stream closure before 470 seconds, at least two echoes, a last echo within 15 seconds of closure, and no client timeout. The Python receipt validator binds the same original stream and requires closure within the observed natural transition window: no earlier than the database idle deadline minus three seconds and no later than the host's suspended observation plus ten seconds. The recorded clock slack is explicit. This avoids counting ordinary idle or lifetime expiration as suspension closure.

Browser relays retain their existing 1,200-second maximum. All three handoffs share a 1,100-second budget, additionally bounded by the outer fixture deadline. Credentials and unused tickets remain in private files or browser memory, never in receipts. The browser driver returns a candidate receipt; console and image checks require the root operator's actual inspection before an exact receipt is accepted.

The old bootstrap ticket has a 30-second lifetime and naturally expires before the 60-second idle boundary. Its refusal is **not independent proof of generation fencing**. The old route and unexpired cookie refusals, repeated after resume, and unchanged suspended state provide the stronger authority checks.

The browser environment uses separate local HTTPS origins and explicit development certificate/SPKI handling. It is not public DNS, public certificate trust or off-host qualification. The accepted browser used a pinned development-certificate SPKI through an owned SSH relay. The separate viewer-denial context ignored development certificate errors. No Mac hosts file changed; public trust is not qualified.

## Source validation and retained failures

- Source reviewers resolved the original old-WebSocket expiry ambiguity before delivery. The reviewed final correction is `463524965b869c06e44dd524aed1e47dc08f58c8`.
- Actual Linux Go WebSocket fixture race tests passed in **1.024 seconds** at that revision.
- The first broader Linux Python suite passed **26 of 27 tests**. The sole failure was the existing `test_preview_gateway_mode.py:test_explicit_mode_configuration_and_callback`, which asserted a literal source branch instead of behavior. This occurred **before binary and image creation**; its failure log is retained.
- Test-only correction `afaf35200eada9145a36bf9dbd312901159b002b` replaced that assertion with the actual argument parser. Existing preview-gateway mode reaches the guarded host check; mixed idle, ACK and conflicting modes are rejected before host access. The affected Linux suite then passed **27 of 27 tests**. No product guard was weakened.
- Local combined fixture checks passed **37 tests** after the passive-stream receipt changes. The parser correction's focused local suite passed **33 tests** in **0.761 seconds**. These are different selections, not cumulative test counts.
- Lab HTTP fixture and browser-driver tests cover explicit lifetime/default-off behavior, real WebSocket bounds and rejected expiry observations. Exact commands, logs, manifests and receipts are indexed in [the evidence inventory](evidence/m5-preview-idle/README.md).
- The corrected full-guest build passed **28 Linux Python checks** in **1.326s**, guest clock/capability race tests in **1.015s**, checkpoint clock tests in **1.020s** and preview bridge race tests in **1.306s**. Its supported role flags were checked before image creation.
- Delivery verified **1,089 source files** and captured **five binary pins**. The fresh `candidate-Qk3sPVUj` image built in **35.061 seconds**. Image build and hash delivery are not runtime acceptance.

## First installed attempt: unsupported guest binary

Run `service-split-4501f4abba2f`, launched once against frozen source `afaf352`, failed the initial browser deadline. Its original result records normal cleanup as verified; no browser receipt was accepted.

Read-only authenticated guest execution confirmed `guest-preview.service` exited with `ExecMainStatus=2` and `flag provided but not defined: -preview`. The image had reused the pinned minimal clock-test guest binary (`d6f4b…`), whose supported flags did not include preview, instead of the full current `cmd/guest-agent`. Candidate metadata and successful formatting therefore did not establish a working guest preview listener. This was not bypassed by restarting an unsupported binary or weakening runtime checks.

The source correction adds authenticated `systemctl is-active guest-preview.service` checks for **both guests before any application startup or browser handoff**. A regression verifies that either inactive bridge prevents both actions. The full current guest agent was subsequently built into fresh `candidate-MKTfI9xs` for the second attempt below. The original frozen source and failed result are preserved unchanged.

The archived first-attempt evidence records unchanged source/binary pins, exact hosts restoration and independent parent preservation. Those checks are separate from its normal-cleanup result.

The [evidence inventory](evidence/m5-preview-idle/README.md) retains the original failed and accepted results separately, together with source/binary pins, browser receipts/images/console classification, typed cleanup, and independent guest/parent checks.

## Second installed attempt: partial browser proof, failed cleanup

Run `service-split-0a187d022a28` used frozen source `3552310` and corrected full-guest `candidate-MKTfI9xs`. The initial browser receipt accepted all six required checks. The passive WebSocket recorded 23 echoes and closed at 00:28:20 UTC, after the natural idle deadline of 00:27:57.827 UTC and before suspended state was observed at 00:28:38.329 UTC. The natural checkpoint succeeded.

During the suspended phase, the foreign-project probe returned HTTP 503 `temporarily_unavailable`; it did **not** wake the machine. No suspended receipt was accepted and no wake phase was qualified. The runtime subsequently failed its browser deadline. Normal network recovery refused cleanup, leaving the original result `cleanup_verified: false`, `retained_for_recovery: true`. The exact source was suspended, the peer genuinely stopped, and no network namespaces remained. The current parent containers, services and firewall matched the baseline. These observations do not substitute for completed teardown.

The scoped classification correction `f3859a`, cherry-picked as `806aeb2`, was reviewed and passed actual PostgreSQL race checks: HTTP **2.484s**, machines **5.540s**. The later accepted run below verifies the corrected behavior. Separate same-boot maintenance collected the exact suspended checkpoint and deleted the genuinely stopped peer through signed helper APIs. Strict collected-history verification and normal network recovery passed. Installation journal/inode/hash checks preceded disposal of the exact fixture schema and owned account/services. This was fixture-schema disposal, not a fabricated CP lifecycle-release receipt. The original failed result remains unchanged. A child-execution permission refusal and a protected-import mode refusal occurred before their respective cleanup mutations and remain recorded; the successful finalizer used a separately executable pinned tool and a protected copy of the unchanged forwarding module.

## Accepted third installed attempt

Fresh installation `service-split-840681c8db2b` used source `2148152` and the corrected `candidate-MKTfI9xs`. All five executables were rebuilt; candidate guest/application and root/data hashes were unchanged and revalidated. The candidate was reused as immutable input; runtime workspaces, authority and schema were fresh.

- **Initial: 6 checks.** Real dashboard sign-in, preview preparation/bootstrap, guest HTTP marker, WebSocket echo and desktop/mobile inspection passed. The extra mobile-panel image makes all controls visible.
- **Suspended: 9 checks.** The natural idle deadline was `00:56:13.213836Z`; the original WebSocket closed at `00:56:15.796Z` after 23 echoes, with its last echo at `00:56:10.804Z` and no client timeout. Suspended state was observed at `00:56:32.470869Z`. Old route/ticket/cookie/HTTP/WebSocket access, viewer and foreign-project requests were refused; the same authorized session observed the machine still suspended. The foreign-project response was now HTTP 403.
- **Wake: 10 checks.** Actual dashboard preview preparation received resuming status and retried the same create key/spec. Resume operation `cda9fec0e3ba9746debaa6df8859754f` produced generation 2 with a new route/origin. New bootstrap, HTTP and WebSocket access worked; old route and unexpired-cookie access stayed denied.

Authenticated guest inspection preserved application PID **720**, start ticks **9470** and boot ID `d295dd47-7e20-4b45-aa40-aba661623fe8`; peer PID **656** and ticks **5947** were unchanged. The independent RAM-only process retained PID **651**, ticks **6678**, and advanced **100006 → 100246**. Disk markers and host-bracketed guest clock checks passed. This is one warm cycle, not the separate two-cycle ACK or terminal-policy qualification.

Normal typed checkpoint cleanup removed the artifact set and source/successor disks, retired the checkpoint, deleted both machines and released reservations. Before/after checks matched **1,089 source files and five binary pins**. Independent final checks found the owned installation, account and runtime/work paths absent, forwarding zero, no namespaces, exact hosts restoration, the local storage service active and old quarantine preserved. Current parent container/service/firewall comparisons matched. Owned browser, SSH relay and private credentials were removed; the separate local PostgreSQL test container was removed with all eight pre-existing local containers preserved.

Console evidence explicitly retains expected pre-login 401, denial 403/409, minimal-fixture favicon 404 and two verbose DOM diagnostics; no unexpected JavaScript failure was observed. `console_clean` does not mean zero logged HTTP errors. Original result metadata is untouched: its generic top-level scope still says “no Ready qualification,” while detailed candidate/runtime evidence records this accepted scope; `preview_idle.stage` retains its final handoff label despite `completed: true`. The generic two-resume and explicit-resume-key flags are false because this mode runs one cycle and proves preview-create key reuse in its own receipt.

## Remaining gates

M5-04 has bounded isolated-lab acceptance for its implemented idle/lease/max-runtime and terminal/preview wake paths. Full M5 retains old-boot recovery, mixed cold-restart ancestry, broader active-I/O and interruption consistency, and the unexplained prior VM hang. Public preview deployment, independent-host/storage qualification and the wider M0–M7 queue remain separate requirements. This report does not close them.
