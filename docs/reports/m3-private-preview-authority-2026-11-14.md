# M3 private-preview authority and relay — 14 November 2026

Default-off source foundation at `8ac5c2f308eb13cffc4442474b761648e1cbbb24`,
rebased onto helper PR #100 (`b722058`). Go source is unchanged from reviewed
`8d19946`; CP authority received node review and transport `fa81a6f` received
coordinator review with no blockers. Actual PostgreSQL/Linux source validation passed with the scope recorded below.
This remains a default-off foundation, not installed relay/browser acceptance.

## Implemented source boundary

Routes bind the trusted chosen host, declared port and full runtime identity.
Discovery is challenged and current-node authenticated. One-use hashed tickets
produce separate preview browser sessions, capped by original issuer authority.
Attachment checks resolve that original principal, project membership and current
incarnation. Routes, sessions and attachment counts/lifetimes are bounded.
Management revocation invalidates dependent authority. Discovery reports remain
enrolled-node reports, not independent root cryptographic attestation.

The dedicated node control/data relay binds one-use nonce, authenticated node,
attachment ID and exact Open request hash. Data delivery is serialized against
cleanup. Four active node streams use bounded chunks/pacing; rotation and shutdown
cancel and join streams. Config remains optional/default false. No HTTP preview
routes, command startup enablement or public ingress are supplied by this slice.

After a gateway consumes `Data.Ready`, it owns that connection: copying must bind
to `Data.Context` and cleanup must close and join it. Broker cleanup cancels the
context and closes unclaimed connections, but cannot directly close a connection
already handed to the receiver. Future HTTP integration must test this boundary.

Expected-host binding assumes a trusted gateway configuration chooses the host.
It does not independently enforce separate registrable domains or implement
POST bootstrap, cookie policy, redirect/header filtering or HTTP/WebSocket origin
checks. Those remain mandatory before preview-browser enablement.

## Validation ledger

Native source checks and reviews preceded the rebase; actual PostgreSQL and Linux source results are now complete. The archived [source inventory](evidence/m3-private-preview-authority/source-manifest.json)
contains 911 entries, all independently matched to the current worktree before
documentation edits. Its serialized SHA-256 is `8541f1787f375dd8d97f359fdfe1f640f25d5e303a70ef615cff7abeeba5c476`.
No installed authority/relay runtime, preview hostname or browser acceptance is
claimed. Existing helper acceptance is separate evidence.

## Next required gate

Integrate CP HTTP authority and relay routes with the dedicated HTTPS preview
origin, trusted host derivation, host-only cookie and one-use POST bootstrap.
Reauthorize each HTTP/WebSocket attachment and independently enforce revocation.
Then qualify actual declared guest-service access, foreign/anonymous denial,
cookie/origin isolation, old-incarnation refusal, bounded I/O and normal cleanup.
Public DNS rollout, suspend/wake and full M3-04/M0–M7 remain open.

## Final actual source-validation results

[Linux/PostgreSQL log](evidence/m3-private-preview-authority/linux-validation.txt)
records machines checks in 8.817s, including eight concurrent attachment attempts
with four admitted, full migrations in 28.346s, focused nodeclient checks in
1.024s and vet success. The first invocation's `-run Preview` selector matched no
broker tests; that invocation is explicitly not broker qualification. The corrected
[full broker race run](evidence/m3-private-preview-authority/linux-broker-validation.txt)
passed in 1.147s.

[Final source verification](evidence/m3-private-preview-authority/final-source-verification.json)
matched all 911 entries with normalized digest
`572f792a0a2d37c90670c8abcde90012d5aabe9cf8c72fdca8fc7c1b91b6d5fe`.
Forwarding remained 0 and the owned namespace listing was empty. Actual current
[before](evidence/m3-private-preview-authority/parent-before.json) and
[after](evidence/m3-private-preview-authority/parent-after.json) parent container
and service lists plus firewall digest all matched
([comparison](evidence/m3-private-preview-authority/parent-comparison.json)).
These checks qualify source/database behavior only; they do not establish an
installed preview relay, HTTP ingress, private browser cookie/origin isolation or
public preview availability.
