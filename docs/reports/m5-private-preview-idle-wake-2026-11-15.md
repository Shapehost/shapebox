# Private-preview warm idle/wake acceptance

Status: the corrected-image run `service-split-0a187d022a28` at frozen source `3552310` **failed the suspended browser deadline**, with `cleanup_verified: false` and `retained_for_recovery: true`. Initial browser acceptance and a natural checkpoint were observed, but no suspended receipt or wake acceptance was obtained. Signed maintenance is pending; another attempt is not yet ready. Draft [PR #112](https://github.com/ccycv/agents-cloud/pull/112), M5 and the full M0–M7 goal remain open.

The preceding [idle policy and terminal-triggered wake report](m5-idle-wake-2026-11-15.md) establishes the separate accepted terminal, keepalive, capacity, user-suspend and maximum-runtime scope. This run must independently establish warm preview behavior; that earlier result is not substituted for it.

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

The browser environment uses separate local HTTPS origins and explicit development certificate/SPKI handling. It is not public DNS, public certificate trust or off-host qualification. The second attempt established only the initial browser phase, not complete warm-wake acceptance.

## Source validation and retained failures

- Source reviewers resolved the original old-WebSocket expiry ambiguity before delivery. The reviewed final correction is `463524965b869c06e44dd524aed1e47dc08f58c8`.
- Actual Linux Go WebSocket fixture race tests passed in **1.024 seconds** at that revision.
- The first broader Linux Python suite passed **26 of 27 tests**. The sole failure was the existing `test_preview_gateway_mode.py:test_explicit_mode_configuration_and_callback`, which asserted a literal source branch instead of behavior. This occurred **before binary and image creation**; its failure log is retained.
- Test-only correction `afaf35200eada9145a36bf9dbd312901159b002b` replaced that assertion with the actual argument parser. Existing preview-gateway mode reaches the guarded host check; mixed idle, ACK and conflicting modes are rejected before host access. The affected Linux suite then passed **27 of 27 tests**. No product guard was weakened.
- Local combined fixture checks passed **37 tests** after the passive-stream receipt changes. The parser correction's focused local suite passed **33 tests** in **0.761 seconds**. These are different selections, not cumulative test counts.
- Lab HTTP fixture and browser-driver tests cover explicit lifetime/default-off behavior, real WebSocket bounds and rejected expiry observations. Exact commands and logs will be indexed with the final sanitized evidence.
- Delivery verified **1,089 source files** and captured **five binary pins**. The fresh `candidate-Qk3sPVUj` image built in **35.061 seconds**. Image build and hash delivery are not runtime acceptance.

## First installed attempt: unsupported guest binary

Run `service-split-4501f4abba2f`, launched once against frozen source `afaf352`, failed the initial browser deadline. Its original result records normal cleanup as verified; no browser receipt was accepted.

Read-only authenticated guest execution confirmed `guest-preview.service` exited with `ExecMainStatus=2` and `flag provided but not defined: -preview`. The image had reused the pinned minimal clock-test guest binary (`d6f4b…`), whose supported flags did not include preview, instead of the full current `cmd/guest-agent`. Candidate metadata and successful formatting therefore did not establish a working guest preview listener. This was not bypassed by restarting an unsupported binary or weakening runtime checks.

The source correction adds authenticated `systemctl is-active guest-preview.service` checks for **both guests before any application startup or browser handoff**. A regression verifies that either inactive bridge prevents both actions. The full current guest agent was subsequently built into fresh `candidate-MKTfI9xs` for the second attempt below. The original frozen source and failed result are preserved unchanged.

Post-run source hashes and parent preservation will be linked when the sanitized evidence is collected; this report does not infer those checks from normal cleanup alone.

Final evidence must retain the original result and service log, exact source inventory and binary pins, initial/suspended/wake browser receipts, inspected images and classified console output, process/RAM/clock/disk observations, typed artifact deletion and released reservations, relay/credential cleanup, exact hosts restoration, forwarding/namespaces, and before/after parent containers, services and firewall comparison. Failed attempts, if any, remain separate from later recovery or acceptance.

## Second installed attempt: partial browser proof, failed cleanup

Run `service-split-0a187d022a28` used frozen source `3552310` and corrected full-guest `candidate-MKTfI9xs`. The initial browser receipt accepted all six required checks. The passive WebSocket recorded 23 echoes and closed at 00:28:20 UTC, after the natural idle deadline of 00:27:57.827 UTC and before suspended state was observed at 00:28:38.329 UTC. The natural checkpoint succeeded.

During the suspended phase, the foreign-project probe returned HTTP 503 `temporarily_unavailable`; it did **not** wake the machine. No suspended receipt was accepted and no wake phase was qualified. The runtime subsequently failed its browser deadline. Normal network recovery refused cleanup, leaving the original result `cleanup_verified: false`, `retained_for_recovery: true`. The exact source was suspended, the peer genuinely stopped, and no network namespaces remained. The current parent containers, services and firewall matched the baseline. These observations do not substitute for completed teardown.

The scoped classification correction `f3859a`, cherry-picked as `806aeb2`, was reviewed and passed actual PostgreSQL race checks: HTTP **2.484s**, machines **5.540s**. This is source validation, not a corrected runtime pass. Maintenance still requires exact signed checkpoint collection and ordinary peer deletion. Its future receipt must remain separate from the unchanged failed result; no next acceptance attempt is ready until maintenance completes.

## Remaining gates

M5-04 private-preview warm wake remains pending this run. Full M5 additionally retains old-boot recovery, mixed cold-restart ancestry, broader active-I/O and interruption consistency, and the unexplained prior VM hang. Public preview deployment, independent-host/storage qualification and the wider M0–M7 queue remain separate requirements. This report does not close them.
