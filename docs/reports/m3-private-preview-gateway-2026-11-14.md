# M3 private preview gateway integration — 2026-11-14

Status: bounded local HTTPS preview acceptance passed. Run `service-split-21bf958c9fd1` completed in 788.929105s with `passed: true` and `cleanup_verified: true`. This report does not close broader M3-04 or the M0–M7 plan.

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

Correction `ef0901f` was reviewed by the node agent. Focused Linux HTTP API checks passed in 1.020s and vet passed. The rebuilt control-plane SHA-256 is `6df0928e3dee7f2ca25180e3773e78343cd101f123009d4cba042c5864f8765a`; its source manifest SHA-256 is `a3d5b5500127209044134363c3f57ffbcb4023f1e69621f4e73d68f690c9ae78`. Attempt 3 uses the same guest image. Its observed browser phases and successful final cleanup are recorded below.

## Attempt 3 accepted local HTTPS behavior

Run `service-split-21bf958c9fd1` delivered receipts for all 20 initial and six cold-phase checks. The final runtime result also passed with normal cleanup.

The native bootstrap submitted the exact dashboard Origin and navigated to the clean `/` URL with the expected guest marker. The Strict host-only cookie, two guest HTTP markers, WebSocket traffic across renewal, and revocation closure were observed. Anonymous, viewer and foreign-project requests were denied; wrong-origin and replayed bootstrap requests were refused. Credential stripping, hostile guest cookie rejection (502), service-worker refusal (403), desktop/mobile display and project-context teardown were checked.

The initial foreign-WebSocket attempt from the dashboard was blocked by dashboard CSP and is not gateway rejection evidence. The repeated attempt from the peer guest origin reached the actual WebSocket handshake and received 403. There were no JavaScript exceptions; expected negative HTTP errors and favicon 404 were explicitly classified rather than described as zero network errors.

An owned held WebSocket remained open for 66,604ms, below the fixture's 120-second cap, with the browser and tunnels live across Stop. After cold restart, the old route returned 409 **before** revocation; current-incarnation HTTP/WebSocket access and peer preservation then passed.

Two diagnostic issues remain in the evidence: a probe initially expected create status 201, while the API correctly returned 202; its owned route consumed a session slot. During the cold phase the four-route/session guard correctly returned `quota_exceeded` (409). After recording the stale-route 409, the executor revoked the owned held route and a fresh route succeeded. No limits were changed or bypassed.

Browser sessions and tunnels were closed and the private credential directory removed after both receipts. The final result records gateway completion, independently verified initial/cold guest markers, closed relays, removed credentials and completed candidate lifecycle. Normal cleanup passed: host mappings were restored to original SHA-256 `aa4ea922e4f2a1277b5aac898f5af3dc4a2f301213c37290506e6add79d89c11`, forwarding was 0, no owned namespaces remained and owned services were inactive.

All 931 final source entries were verified against normalized manifest SHA-256 `a3d5b5500127209044134363c3f57ffbcb4023f1e69621f4e73d68f690c9ae78`. The final parent snapshot matched the original seven containers, services and firewall. This final equality does not erase the unexplained extra container/firewall difference after attempt 2; that intermediate interval remains explicitly unqualified.

## Remaining scope

This acceptance covers the explicitly configured local HTTPS lab origins, installed helper/node relay, actual browser HTTP/WebSocket behavior, bounded authorization negatives, cold restart and normal teardown. It does not establish public DNS/certificate deployment, production availability, suspend/wake, broader hostile-guest or revocation qualification, independent-host/storage durability, or full M3/M0–M7 completion.

The earlier failed attempts remain in the ledger. No permission, route limit or cleanup guard was bypassed to obtain the final pass.
