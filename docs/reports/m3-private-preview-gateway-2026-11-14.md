# M3 private preview gateway integration — 2026-11-14

Status: implemented source and targeted validation; fresh image build and combined runtime/browser acceptance are pending. This report does not close M3-04 or the M0–M7 plan.

The source checkpoint is `3c6c24bbed4bfdea0a10ab5788dec71ba8bf4bcc`. The delivered inventory contains 931 source entries, with manifest SHA-256 `70dcedfa10882b41d8baa040380772c4b9708221a224a0e4a5c0ecab2a0b3c52`. That inventory identifies the pre-runtime checkpoint; it is not evidence of installed behavior or a successful browser session.

## Implemented behavior

Explicit opt-in connects the existing signed preview helper and dedicated node relay to an HTTPS gateway on a separate registrable domain. Default configuration remains disabled. Route authority binds the declared port, project, machine incarnation and current user session. Requests use the exact authenticated node pairing rather than DNS-based upstream selection.

The dashboard prepares a route using a retained idempotency key, then exposes a separate native form submission. The one-use bootstrap token is POSTed to the trusted preview origin, never placed in a URL. The gateway sets a Secure, HttpOnly, host-only, SameSite=Strict cookie and returns a nonce-CSP landing page that navigates to the clean application path. The UI clears pending tokens on expiry, dismissal, logout, project change or machine-generation change.

The gateway validates host/origin policy and rejects sibling-site requests, unauthorized WebSocket origins and service-worker registration. It strips platform credentials before forwarding and rejects tenant cookies with a Domain attribute or reserved names. Independent authority checks and lease renewal bound active access. Stream cleanup joins owned I/O; attachment release follows the node Close acknowledgement rather than merely closing the browser socket.

The isolated lab mode uses a fresh installed runtime with explicit `[8080]` profile/candidate declarations, separate loopback TLS listeners, and owned temporary host mappings. Host restoration is attempted even if gateway stop or log close fails. Foreign host-file drift remains a failed cleanup with retained recovery evidence; it is not overwritten silently.

## Validation observed so far

| Check | Observed result |
| --- | --- |
| Linux preview origin tests | Passed, 1.010s |
| Linux preview gateway tests | Passed, 1.045s |
| Linux HTTP guest fixture tests | Passed, 1.011s |
| Linux configuration tests | Passed, 1.011s |
| Linux HTTP API focused tests | Passed, 1.019s |
| Linux control-plane focused tests | Passed, 1.023s |
| Linux service installer tests | Passed, 1.025s |
| PostgreSQL HTTP preview tests | Seven tests passed, 8.672s |
| Go vet | Passed |
| Python gateway fixture tests | Six passed |
| Native preview UI tests | Eight passed |
| Native cleanup failure regressions | Two passed |
| Node-agent command test selection | No matching tests; not behavior qualification |

The UI regression fixes the reviewed native-form field mismatch (`token`, matching the gateway parser). Cleanup regressions prove host restoration is attempted after stop/log failures and that foreign-drift refusal remains a failure. These targeted results do not establish full-suite, browser or production readiness.

## Pending acceptance

- Complete and identify the fresh preview-enabled guest image; verify delivered source and artifact hashes.
- Exercise actual dashboard preparation and POST bootstrap across distinct HTTPS registrable domains, with no token in URLs or tenant-visible platform cookies.
- Verify guest HTTP and WebSocket behavior, renewals, active revocation, role/project denial, host/origin isolation and browser console outcomes.
- Verify cold restart rejects old incarnation authority while fresh preview access works, with the peer preserved.
- Verify normal teardown restores exact host mappings and networking, removes owned credentials/services/runtime data, and preserves the existing parent applications.

No successful runtime attempt is recorded at this checkpoint. Public DNS/certificate deployment, suspend/wake, broader hostile-guest qualification and independent-host/storage gates remain separate work.
