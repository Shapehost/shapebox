# Administrator node overview — 6 November 2026

Actual TLS browser verification passed for administrator host inventory, manual refresh, one-time enrollment-ticket handling and revocation. The [sanitized receipt](evidence/m1-node-overview/browser-verification.json) binds source/module/binary hashes, five visually reviewed screenshots, revision boundaries and cleanup. Exact commit `7b172e1ea641dfd3bab4cf4ff77a78946a38d988` passed review with no blockers and source/module/image hash verification; [PR #15](https://github.com/ccycv/agents-cloud/pull/15) merged as `854bbc6`.

The browser issued a ticket and an actual node enrolled. Issuance replay returned metadata only; dismiss/reload cleared the raw ticket, with no browser storage or query-string secret. Hostile script-like inventory text rendered as text. Reported capabilities and unschedulable status were labelled explicitly; desktop and 390×844 mobile views had no horizontal overflow.

Canceling revocation sent no request and preserved Validating state. Confirming returned HTTP 204, displayed Revoked and caused the actual node's mTLS heartbeat to receive HTTP 403. A viewer saw no host controls and list/issue/revoke APIs each returned HTTP 403. After administrator demotion, refresh returned HTTP 403 and cleared both live ticket text and host data, with the correct permission-loss message.

Visual evidence: [desktop](evidence/m1-node-overview/hosts-desktop.png), [mobile](evidence/m1-node-overview/hosts-mobile.png), [viewer](evidence/m1-node-overview/viewer.png), [revoked node](evidence/m1-node-overview/revoked.png), [permission loss](evidence/m1-node-overview/permission-lost.png). No credentials are visible.

## Findings, tests and revision boundary

Review exposed an asynchronous UI response race; ticket-specific generation checks were added so an older in-flight retry cannot replace a newer ticket response or restore a dismissed secret. Existing session-epoch checks continue to clear data after permission loss. Five Node behavioral tests passed. PostgreSQL HTTP race tests passed in 2.889 seconds and vet passed after that fix.

A final permission-loss message-only correction followed. The first four screenshots and host/ticket/revoke/viewer flows used binary `ccb7b147e15063dc5dcc275831d5f8c129f66a43fed3f2b907b2406e12a3042a`; final demotion flow/image used `1d68f9467f3675710ccdea183329bc32c0e3003bac63d78a480ee8757f7bb6aa`. Final Node tests, Go unit compilation and vet passed. The PostgreSQL race run preceded this message-only change and is not relabelled as testing the later revision. The receipt records final source hashes and each screenshot's actual binary.

Root closed both browser sessions/tunnel, stopped the temporary server, dropped the owned schema and removed remote/local temporary credentials and private logs; cleanup is verified. This is a completed disposable test, not a running deployment. No new parent preservation check is inferred beyond separately reported observations.

## Remaining scope

[Operator workflow](../node-enrollment-setup.md). The overview does not install a host, run privileged smoke, promote Ready, schedule workloads or provide runtime-helper access. Manual refresh is not a live inventory stream. Raw tickets cannot be recovered from metadata replay. Broader M1 packaging/helper/Ready/recovery and original M0 dedicated-host/Android checkpoint-cycle gates remain open.

Executed checks:

```sh
node --test internal/httpapi/assets_test.mjs
go test -p 2 -race -tags integration -count=1 ./internal/httpapi
go vet ./internal/httpapi
# After the message-only correction:
go test -p 2 ./internal/httpapi
```

The Playwright CLI used installed Chrome with a dedicated context accepting only the disposable fixture's self-signed TLS certificate error. The OS trust store and SSH verification were not changed. Expected unauthenticated-session and permission-denial HTTP errors appeared in the console; no JavaScript exception was observed.
