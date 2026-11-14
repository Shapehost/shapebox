# M3 private preview gateway integration — 2026-11-14

Status: implemented source and targeted validation; the fresh candidate image has built, while combined runtime/browser acceptance remains pending. This report does not close M3-04 or the M0–M7 plan.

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

## Image and runtime attempt ledger

The fresh preview candidate `candidate-bbwwTMTz` built in 54.470s. It has not been promoted. The build log records these executable SHA-256 values (these are binary hashes, not root/data image hashes):

| Binary | SHA-256 |
| --- | --- |
| control-plane | `85fc55792b5e0079ccd9ff1d1daf0bb10eade3defaef3f6daccdde782f7722da` |
| guest-agent | `aca42d9b508874b92e0d6dce32cbb7ca9682cc1b806baa76ea98f424952fcec8` |
| node-agent | `86c30b9bd71f636ebe9917ecb71baec233222a240dc2e9f13ca2f2eff3b13a69` |
| preview-http-fixture | `cc1889461358e24a03a0943183e721d5e7ebcb67515c9a2167ccee6bc2573bf2` |
| vmctl | `2e5285a210eae0903867484c27a12499c86826a1472b49edef7306f0767b0f1a` |

Attempt 1, `service-split-42589c02e74d`, failed the 24 GiB free-space guard before runtime acceptance. Normal cleanup passed. The actual parent containers, services and firewall matched their baseline. This is a failed preflight, not a preview behavior failure or acceptance pass.

The executor archived only the owned historical candidates `candidate-y47TkbGH` and `candidate-cR2tRxzc` to `/opt/agents-cloud-lab/archived-linux-candidates`, preserving their images using `cp -a --sparse=always`. The first comparison followed dangling rootfs links and failed; no originals were deleted then. A subsequent `diff --no-dereference -qr` verified the copies before the originals were removed. Data-filesystem free space afterward was 26,355,802,112 bytes. The older SGSB/r0 candidates and latest candidate were not changed.

Attempt 2, `service-split-8ae7f49e8d09`, failed at the actual browser bootstrap: the dashboard no-referrer policy/form noreferrer caused `Origin: null`, which the strict gateway correctly refused. A deliberately invalid failure receipt terminated the run; normal cleanup and exact host-mapping restoration passed. Browser sessions and strict SSH forwards were closed, and the private mode-0700 directory was removed. Forwarding was 0 and no owned namespaces remained.

Parent preservation is **not established for this interval**: all seven original containers remained, but `f99e2234e7b4` (`admiring_jones`) was additionally present. Services matched; the firewall digest differed. The cause is unknown. No parent application or firewall mutations were performed by this task; the differing snapshot must not be reported as an unchanged parent.

Correction `ef0901f` was reviewed by the node agent. Focused Linux HTTP API checks passed in 1.020s and vet passed. The rebuilt control-plane SHA-256 is `6df0928e3dee7f2ca25180e3773e78343cd101f123009d4cba042c5864f8765a`; its source manifest SHA-256 is `a3d5b5500127209044134363c3f57ffbcb4023f1e69621f4e73d68f690c9ae78`. Attempt 3 is running with the same guest image. No combined browser/runtime pass is recorded.

## Pending acceptance

- Verify the completed candidate and delivered artifacts throughout the runtime acceptance cycle.
- Exercise actual dashboard preparation and POST bootstrap across distinct HTTPS registrable domains, with no token in URLs or tenant-visible platform cookies.
- Verify guest HTTP and WebSocket behavior, renewals, active revocation, role/project denial, host/origin isolation and browser console outcomes.
- Verify cold restart rejects old incarnation authority while fresh preview access works, with the peer preserved.
- Verify normal teardown restores exact host mappings and networking, removes owned credentials/services/runtime data, and preserves the existing parent applications.

No successful runtime attempt is recorded at this checkpoint. Public DNS/certificate deployment, suspend/wake, broader hostile-guest qualification and independent-host/storage gates remain separate work.
