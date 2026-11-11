# Operation event consumers — bounded client contract

Browser and CLI consume the operation-scoped SSE endpoint as immutable change notifications. They refresh the authorized operation snapshot for actual state; event metadata is not a machine-liveness assertion. Current browser evidence uses a native loopback synthetic fixture, not guests.

The browser keeps one stream for the active scope, suppresses duplicate notifications and fences stale callbacks across project/operation changes, logout and authorization loss. Running/succeeded display comes from authoritative snapshot responses. Terminal status closes the stream. A 180-second budget applies to live notifications and scheduling automatic refreshes across reconnects, fallback and errors. Snapshot refreshes already in flight retain their individual 15-second API request timeouts; expiry does not abort those requests.

CLI watch uses `--interval` as reconnect backoff. It commits a cursor only after the corresponding snapshot is emitted, so interrupted output cannot skip unseen state. Transport errors,429 and5xx use bounded snapshot/retry handling. HTTP409 is an explicit failure; clients do not reset the cursor silently or skip missing history. Exact original session/project authorization and endpoint gap semantics remain in force.

Acceptance requires actual browser stream lifecycle and actual TLS CLI reconnect behavior, bounded timeout/backpressure, duplicate suppression, terminal closure, scope/revocation fences and clean shutdown. Synthetic operation fixtures establish consumer protocol behavior only. They do not qualify a guest lifecycle or active-fleet renewal.
