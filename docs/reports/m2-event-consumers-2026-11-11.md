# Operation event consumers verification — 11 November 2026

Actual native-loopback browser acceptance passed against a synthetic operation fixture. [Browser result](evidence/m2-event-consumers/browser-result.json), status/closed receipts and [desktop](evidence/m2-event-consumers/events-running.png)/[mobile](evidence/m2-event-consumers/events-mobile.png) screenshots are retained. Visual review passed; mobile client/scroll width was 375px. One active SSE stream suppressed duplicates, authoritative snapshots showed running/succeeded, and terminal/scope/logout/revocation closed streams. Final accounting was five opens/five closes; browser and fixture closed.

[All 31 JavaScript tests](evidence/m2-event-consumers/ui-tests.log) passed. CLI race tests passed: userclient 4.544 s and vmctl 1.056 s; vet and control-plane/vmctl builds passed. Actual [TLS run b693bc9101a4](evidence/m2-event-consumers/result.json) passed in 66.178 seconds with verified cleanup and all 265 [source hashes](evidence/m2-event-consumers/hashes.json) matching. [Captured tests](evidence/m2-event-consumers/tests.log) retain validation output.

The CLI treats interval as reconnect backoff, commits cursor after snapshot emission, bounds transport/429/5xx snapshot retries and surfaces HTTP 409 without silently resetting history. The browser stops live notifications and scheduling automatic refreshes after a shared 180-second budget, including fallback and errors. Snapshot refreshes already in flight retain their individual 15-second API timeouts; stream-scope fences remain in force. See [contract](../architecture/operation-event-consumers.md).

Evidence is synthetic notification/snapshot behavior, not actual microVM execution. The separate two-guest active-fleet qualification run is still awaiting real renewal windows and receives no completion credit here. Final CLI receipt, source bindings and cleanup are recorded; wider M0–M7 gates remain open.

## Actual CLI reconnect acceptance

The same vmctl watch process survived SIGKILL of the disposable control plane and its restart on the same port. It emitted fresh pending/running/succeeded snapshots and reached terminal revision 2. A history gap returned explicit HTTP 409 without resetting the cursor. Private state checks passed. The base endpoint also passed its 60-second/10-heartbeat, replay, logout and unchanged-outbox assertions.

Cleanup passed for this synthetic fixture. No consumer-specific parent before/after comparison was captured; the separate qualification baseline spans a broader interval and cannot establish exact preservation for this consumer window. No parent-preservation claim is made here.
