# M3 Linux desktop integration — 2026-11-14

Status: **bounded integrated desktop acceptance passed** in run
`4443c0b7f898` at source `e3edbf12679af30e91c8c35a5b0d3d84f45ac20d`,
716.876261s, with normal cleanup verified and 804 source hashes matching.
Both initial and cold-restart browser receipts passed. Full M3 and original
M0–M7 exit gates remain open; this is the tested Linux desktop vertical slice.
Delivered in [PR #90](https://github.com/ccycv/agents-cloud/pull/90), merged as
`0dbf00a72efe8c1dee1d0458b0b5baa8ed7878e1` after final revision review.

## Scope

A separate Linux desktop candidate adds Xfce, TigerVNC and a pinned official
Firefox artifact. The minimal image remains unchanged. Browser noVNC connects
through the authenticated desktop gateway, a dedicated node relay, the signed
helper path and the assigned guest's fixed desktop endpoint. Interactive control
and server-enforced viewer rights are both required for completion; client-side
view-only settings are not the authorization boundary.

The integration builds on the previously reviewed RFB core and desktop authority
foundation. Current source adds route/UI/relay/helper/guest-supervisor wiring,
rate and concurrency limits, independent revocation checks and the separate image
builder. Its source tests do not establish live image or browser qualification.

## Source validation recorded so far

These historical results were reported by the owning agents/root during
integration. Later checks and exact known commands are recorded below; final
acceptance evidence must be linked after the active run.

| Check | Observed result | Boundary |
| --- | --- | --- |
| Guest desktop bridge race tests | Pass, 1.344 s | Source/package tests |
| Host runtime race tests | Pass, 12.634 s | Source/package tests |
| Local helper race tests | Pass, 1.678 s | Source/package tests |
| RFB race tests | Pass, 1.688 s | Source/package tests |
| Desktop UI tests | 5 passed | JavaScript tests, not live browser |
| Existing terminal tests | 27 passed | Compatibility tests |
| HTTP asset tests | Pass, 0.298 s | Source/package tests |
| Desktop builder syntax and whitespace | `bash -n` and `git diff --check` passed | No image execution claim |

Root's subsequent combined native run passed hostruntime (18.069 s) and
httpapi (2.079 s); RFB and bridge results were cached passes. It did **not**
establish an all-package native pass: a localhelper readiness-socket test failed
with the Mac default temporary-path length (`TMPDIR=/tmp` rerun was pending at that observation), and
serviceinstall `TestTicketRecordOmitsDigest` returned `Linux required`. The latter
required Linux execution; subsequent Linux serviceinstall passes are recorded
below. Nodeclient and desktoprelay were pending at that observation; their later
passes appear in Additional source and fixture results. These attempts must not
be silently replaced with a blanket native-pass statement.

Later gateway/node relay, Linux and source-review results are recorded below.
The earlier failures remain part of the ledger; they are not all-native passes.

## Image attempts

### Attempt 1 — retained failure

Candidate `candidate-Uvw4xRVc` failed safely after approximately 19 seconds at
exact snapshot package resolution, before package installation. The requested
`libxt6` name is absent from the Ubuntu 24.04 snapshot. The corrected name is
`libxt6t64`; root's authenticated snapshot query reports candidate
`1:1.2.1-1.2build1` in noble/main, consistent with the
[official Ubuntu libxt package source](https://packages.ubuntu.com/en/source/noble/libxt).

The builder now uses `libxt6t64` and names the missing package in resolution
errors. This correction does not change the signed snapshot or relax exact
version selection. The failed attempt must remain distinct from any later pass.

### Attempt 2 — retained normalization failure

Root launched a fresh build under `desktop-image-6b4951cc66ad-r2`. The delivered
guest-agent SHA-256 is
`1e243af96c17e672444911d35cbcee2947716108488fd781ed7f779f80e0d81b`.
Root reported 285 source hashes verified. Candidate `candidate-WmQckEG4`
completed package installation, signed Firefox verification/version checks and
filesystem formatting, then failed after 3m15.518s because the shared normalizer
accepted only the minimal-image parent and 2 GiB root size. No successful image
completion or runtime qualification is claimed.

The normalizer now uses an explicit two-parent allowlist: `linux-images` retains
its 2 GiB root bound and `desktop-images` accepts a 4 GiB root; both retain 1 GiB
data disks. Candidate-name, isolated-copy, private ownership, no-symlink,
never-published and pinned-tool guards remain in place. Three focused unit tests
cover exact parent/role bounds and rejection of other parents, nested paths,
non-candidate names and unknown roles. They passed locally; a fresh third image
build was pending at that point; subsequent attempts are recorded below.

### Attempt 3 — retained inode-geometry failure

Candidate `candidate-oZEFzWUb` failed after 2m30.738s because the 4 GiB
formatter default produced 262144 inodes, exceeding the normalizer's existing
131072-inode bound. The desktop root formatter now explicitly requests
`-N 131072`; the shared geometry/output bounds remain unchanged. A pre-format
32760-entry tree limit conservatively reserves filesystem-created entries and
bounds normalization command output. A sparse 4 GiB geometry regression accepts
131072 inodes and rejects 262144; all four normalizer tests pass. A fresh fourth
build and free-disk check were then required; the subsequent image pass is
recorded below.

### Attempt 4 — image build passed, runtime qualification pending

Candidate `candidate-kod81VE6` completed in 1m43.061s. Root reported these
artifact SHA-256 values:

| Artifact | SHA-256 |
| --- | --- |
| Root disk | `e3efdb8d09c65eb5e5b6fe7c3ed3cd5b30797e41279d2871b929f48d404c3a5b` |
| Data disk | `543a7a2d4a43a49f40257e9f8c425b07447d27be1f0e7222777dfddb7e69f828` |
| Guest agent | `1e243af96c17e672444911d35cbcee2947716108488fd781ed7f779f80e0d81b` |

Root normalization covered 26988 ordinary inodes; data normalization covered
five. Filesystem checks were clean and preserved-byte verification passed.
Reproducibility remains explicitly false: this is not an independent-build
comparison. Image completion does not establish boot, browser or desktop
acceptance. Earlier failed candidates remain separate evidence.

The provisional candidate bounds are a 4 GiB root disk and 1 GiB data disk.
Provisional runtime sizing is 2 vCPU, 2048 MiB guest memory plus 512 MiB overhead,
and a 6144 MiB disk reservation. These are explicit experimental settings, not
measured sufficient capacity or a production default.

## Additional source and fixture results

CP reported desktoprelay race tests passed in 1.555s, covering pairing,
text/oversize close codes, pacing and cancellation. Actual PostgreSQL HTTP
desktop tests passed in 8.025s, covering authorization/CSRF/origin, one-use
tickets, mandatory view/control filtering and active revocation. Nodeclient race
tests passed in 24.129s and HTTP API tests in 1.662s; owned-package vet passed.
The final source includes bounded admission caps of 16 data and 64 control
connections; PostgreSQL admission-race tests passed in 2.660s. Root reported the
second disposable local PostgreSQL fixture removed with seven unrelated
containers preserved.

Linux guest bridge (1.175s), local helper (6.921s) and service installer (1.079s)
tests passed. A new Linux hostruntime transport test failed and was corrected;
its corrected rerun passed in 26.639s. Root verified 797 source hashes match. The desktop fixture has 13 passing Python
tests. These results do not replace its two required real-browser receipts:
initial attachment and attachment after cold restart.

## Runtime attempts and isolated VM prerequisite recovery

1. `service-split-8d98ac9f27dc` failed during control-plane startup because the
   harness had not supplied the execution-signing key. Owned cleanup completed.
   The harness now prepares that prerequisite before launch.
2. `cf0e7eee867d` failed preflight with `NeedsReboot`; owned cleanup completed.
   The VM's libc6 reboot marker was timestamped 06:31:41 and predated the desktop
   attempt. This is retained as a prerequisite failure, not a desktop pass.
3. `service-split-5785049c1d95` timed out after 180s during qualification:
   `ip_forward` was 0 after the isolated VM reboot. Cleanup completed. Harness
   correction `686434b` explicitly manages and rolls back lab forwarding.
4. `service-split-1d0f9e529c2a` accepted qualification, then helper assignment
   probe `452f1592b3b570b893fdde242979f0f9` rejected the disk floor:
   24,176,111,616 bytes available versus 26,575,110,144 required. Cleanup
   completed and forwarding returned to 0. No browser acceptance is inferred.
5. `service-split-2076c52677ff` at `c1f450e` passed qualification, persistent
   boot, Firefox version and active guest-desktop checks and reached the initial
   browser phase. Authenticated session creation and ticket issuance succeeded,
   but attachment closed with code 1006 and zero binary frames. An intentionally
   all-false browser receipt triggered cleanup; it is a failure receipt, not a
   successful browser observation. Initial cleanup then failed because drain did
   not support the guest-exec intent; both failures remain retained.
6. `service-split-6786bc698468` at `e5910fb` failed initial helper Open with
   `recovery_required` and zero RFB data. Root verified 798 source hashes.
   Diagnostic changes later enabled rendering and interaction, but this run is
   explicitly **failed**, not qualification. Its failed browser receipt triggered
   verified cleanup successfully this time.

Commit `c1f450e` moves the complete disk check before lab provisioning: available
bytes are `statvfs.f_bavail * f_frsize` and must cover both 12288 MiB disk
reservations plus the 768 MiB floor, totaling 25344 MiB. Each reservation already
includes the 6144 MiB runtime disk and 6144 MiB snapshot budget. The source
returns this accounting in the fixture receipt; it neither reduces runtime
reservations nor treats sparse allocation as quota capacity.

Root verified no mounts or loop attachments, archived metadata/logs under
`/var/lib/agents-cloud/reports/desktop-failed-build-<candidate>`, then removed
only the three failed unpublished image candidates: `candidate-Uvw4xRVc`,
`candidate-WmQckEG4` and `candidate-oZEFzWUb`. Available space afterward was
28,506,935,296 bytes. Successful `candidate-kod81VE6` was preserved. This was
owned failed-build cleanup, not removal of unrelated images or application data.

Root gracefully rebooted only the isolated `agents-cloud-m0-01` VM. Its boot ID
changed from `7d7469d6-251e-4d28-b263-fa7e5bc3a5a3` to
`d210df66-878d-43b6-9a31-7602cab5afa4`; kernel `6.8.0-149` remained unchanged.
After reboot the marker was absent, the clock was synchronized, and the XFS
`vdb` mount retained mode 0700. PostgreSQL and the local object store were
explicitly restored; existing store verification passed. Parent containers,
services and normalized firewall state matched the baseline after the isolated
VM reboot. Root owns the retained evidence folder; these statements record its
observed checks and do not imply a parent-host reboot or independent-host test.

## Attempt 5 recovery and preservation limits

Source `e5910fb` adds fixed-label diagnostics and permits completed guest-exec
intent draining only when bound to the stopped owner. Eight new Linux cases
passed in 0.007s and helper desktop tests passed in 0.006s. Root subsequently
verified maintenance cleanup: forwarding returned to 0; current network state
matched except the expected rollback; runtime, work directory, schema, account
and owned units were removed. This recovery does not turn the original failed
run or failed initial cleanup into a pass.

After attempt 5, parent services were preserved and all previously present
containers remained, but an additional transient container `70442ea21efe`
(`elastic_hodgkin`) appeared and the firewall hash changed. That container
vanished before inspection. A later follow-up snapshot (`desktop-parent-after-attempt5-followup.json`)
matched the original containers, services and firewall hash. Final observed
parent state therefore matched baseline; the transient drift remains recorded
without attribution. This is not a claim of uninterrupted equality throughout
the attempt. Earlier comparisons apply only to their observation windows.

## Attempt 6 diagnostic findings and subsequent corrections

The guest clock read 1794643868.262 while host observations bracketed it at
1794643869.930 and 1794643872.993. After a diagnostic guest clock adjustment to
host time plus three seconds, the same session rendered the actual Xfce desktop
at 1280×800; pointer interaction opened a terminal, keyboard input worked and
the connection renewed for minutes. These observations isolate a timing issue;
the manually modified run remains failed acceptance.

Archive-created directories throughout the extracted Firefox tree were mode
0700 from the private build umask; the files were readable. Changing only those directories to 0755 during diagnosis
enabled a visible Firefox window. Root observed UID 1000 `Web Content` and
`Isolated WebCo` processes with Seccomp mode 2. This is bounded diagnostic
process evidence, not full browser-sandbox certification or an unmodified-image
pass.

Pending corrected source includes:

- `c1f18f9`: guest-only monotonic 30-second cap and source-expiry anti-replay.
- `d900aed`: physical traversal normalizes directories only within the owned
  extracted Firefox tree to 0755, without following symlinks; build-time
  `runuser` checks desktop-user browser/`omni.ja` readability and Firefox version.
- `7150ee6`: UI avoids disconnecting an already-closed RFB connection; six
  JavaScript tests passed.

Guest bridge race tests passed in 1.628s and contract tests in 1.177s. Updated Linux checks at `7150ee6` passed: serviceinstall 0.035s, bridge
0.165s and helper 0.005s; 798 source hashes matched. Fresh unmodified
runtime/browser acceptance remains required. No result is
inferred from diagnostic success. Full M0–M7 remains open.

## Corrected image r5 and runtime attempt 7

Fresh candidate `candidate-PLvTL2ch`, built under
`/opt/agents-cloud-lab/desktop-image-7150ee6-r5`, completed in 2m1.993s.
Firefox 160.0 version checking as the non-root desktop user passed. Image metadata
evidence is present; prior `candidate-kod81VE6` remains preserved.

| Artifact | SHA-256 |
| --- | --- |
| Guest agent | `730cd3919c6d5eb185a69a12e4343b9031f52cf2b1ddb22a101c58b78d6d72bc` |
| Root disk | `ca85d2c41f4ad7b831c82cfd417b04b6ae315f6d4301b76041e71b4a860fa1cc` |
| Data disk | `543a7a2d4a43a49f40257e9f8c425b07447d27be1f0e7222777dfddb7e69f828` |

Attempt 7, `service-split-680dd14f221c` at `7150ee6`, is **failed** on
revocation. Owned cleanup was verified. It used the fresh image without manual
clock or permission changes. The actual 1280×800 Xfce desktop rendered; pointer
interaction opened a terminal and keyboard input typed `desktop-control-ok`.
Firefox displayed a window, with UID 1000 content processes in Seccomp mode 2.
Renewal lasted 65711ms. Viewer control API access returned 403; a hostile client
that disabled `viewOnly` and sent a key was closed by the server with code 1006.
Normal disconnect reached closed state 3 and reconnect worked. No positive-path
browser errors were observed before the revocation failure.

DELETE revocation returned 405 because the global `ServeHTTP` method allowlist
admitted only GET/POST. Consequently there is no passing initial browser receipt
and no cold-restart acceptance. Safe evidence files use the
`runtime-attempt7-*` prefix and screenshots were copied. The external example.com
HTTPS request displayed a Cloudflare block page: this is site-specific response
evidence, not qualification of the site's expected content.
The new parent baseline before attempt 7 matched the original containers,
services and firewall hash. Final preservation still requires its post-run check.

Correction `d597c15` permits DELETE only for the exact desktop route while
retaining Origin, JSON, authentication and CSRF checks. Tests through full
`ServeHTTP` with actual PostgreSQL passed under race detection in 14.238s;
ordinary HTTP tests passed in 0.433s. The disposable PostgreSQL fixture was
removed and preexisting containers preserved, recorded in
`/tmp/desktop-delete-db-cleanup.json`. Subsequent attempts below use the
corrected control plane; no acceptance result is inferred from the fix alone.

## Required combined acceptance

- Successful signed image build, exact package/archive provenance, filesystem
  fit, pinned Firefox verification and executable TigerVNC option compatibility.
- Qualification and boot of this separate candidate through the normal owned
  runtime path; actual display readiness and guest supervisor epochs.
- Real dashboard/noVNC connection through authenticated gateway, node relay and
  helper, with visible desktop and correct rendering.
- Operator keyboard/pointer interaction, usable Firefox and persistent desktop
  home/workspace data under `/data` across the required lifecycle.
- Viewer connection plus handcrafted forbidden input rejected by the trusted
  gateway; no claim based solely on the browser's view-only option.
- Ticket replay/identity fencing, independent authorization revocation, lifecycle
  closure and bounded slow-client behavior through the combined path.
- Relevant terminal compatibility and current source review, followed by exact
  source/binary alignment, owned fixture cleanup and preservation evidence for
  the parent host and unrelated applications.

A passing subset must be reported as that subset. Off-host durability,
independent-host recovery, compressed-publication rollout and other original
plan gates are not established by desktop acceptance.

## Evidence to attach at finalization

Record the tested source SHA and final reviewed SHA separately; retained failed
attempt receipts; successful image manifest and safe build log; runtime/browser
result and screenshots; source/binary hash checks; and owned cleanup plus parent
preservation receipts. Exclude credentials, bootstrap tickets, private handoff
files and access-bearing URLs from committed evidence.

## Attempt 8 qualification failure and maintenance recovery

`service-split-9d1238f76fac` at `d597c15` never reached browser handoff.
Automatic qualification returned `success:false` for `http-allow`, while DNS,
guest readiness, storage and qualification cleanup were true. The node entered
failed systemd state and outer cleanup preserved the unresolved state. The
planned abort wait timed out; no browser receipt was submitted. A later read-only
HTTP request from the lab VM returned 200 in 0.092483s, but this was not a guest
request and does not override the failed qualification.

Root reset only the exact owned stopped node's failed state after confirming
MainPID 0, then used existing network recovery. Maintenance cleanup verified:
forwarding 0, current network preserved, and runtime/work/schema removed. The
original run remains failed. Parent-after-8 comparison matched baseline
containers, services and firewall. Collected evidence includes the
`runtime-attempt8` result, service state, qualification receipt, journal and
maintenance recovery.

## Strict lineage drain correction — source checks passed

Modern restart history uses `persistent-lineage`. The generic rejection of
unknown `*.intent.json` records prevented drain even after successful cold
restart and deletion. Historical explicit rejection of `persistent-restarts`
remains correct. Correction `d21cc33` reuses strict lineage validators and
requires the complete chain stopped/deleted with owned resources absent; it
does not skip arbitrary intents. It also handles the exact owned stopped
service's failed-state reset. Twenty-five Python tests passed and the CP agent
reported no blocking source-review findings.

Linux serviceinstall passed in 0.042s. The full hostruntime run (26.915s) failed
only the new positive test because its `/tmp` fixture violated protected-ancestor
requirements. Test-only `62842b3` places that fixture under private mode-0700
`/run`; the corrected full hostruntime rerun passed in 22.378s. Helper desktop tests
passed in 0.005s and two cleanup Python tests passed in 0.001s. Root verified
801 source hashes match. These close the recorded source-test rerun gap, not
actual cold-restart desktop acceptance.

## Attempt 9 — failed console-clean acceptance

`service-split-d49e66d71af4` at `62842b3` used corrected image
`candidate-PLvTL2ch`; guest-agent SHA-256 remained
`730cd3919c6d5eb185a69a12e4343b9031f52cf2b1ddb22a101c58b78d6d72bc`.
Initial browser acceptance failed `console_clean`: noVNC logged
`Disconnection timed out` after local UI disconnect. The failed receipt ended
the run before cold restart. The result records `passed:false` and
`cleanup_verified:true`.

Other observed checks passed: desktop rendering at 1280×800, control input
`browser-acceptance-marker`, Firefox loading kernel.org over HTTPS, renewal for
58579ms, viewer rendering, control API 403, hostile viewer input closed with
code 1006, local disconnect with socket state 3 and canvas removal, successful
reconnect, and DELETE revocation returning 200 with closure in 3782ms. These
bounded observations do not override the failed receipt.

Fix `5bd5f86` preserves the socket `onclose` handler owned by noVNC when an RFB
instance exists. Seven UI tests passed; vendored noVNC remains unchanged.
Attempt 10 is active at `5bd5f86` using the same guest image and rebuilt
control plane; 801 source hashes match. Its run ID is `6ca834e24cdf`; final outcome remains pending. Both initial and cold-restart receipts remain required, followed by
normal deletion/lineage drain, released holds and final source/parent/network
verification. Earlier diagnostic successes or recovered failures cannot replace
combined acceptance.

## Current evidence inventory

Retained evidence now includes run 8 and run 9 results/service logs, final source
hashes, UI-close binary and lineage manifests, the r5 image build log and run 9
screenshots. These artifacts support their individual observed boundaries; they
do not constitute a passing combined acceptance receipt. Root owns evidence
archival and final safe-link verification.

## Attempt 10 initial receipt passed

Run `6ca834e24cdf` has an all-true initial browser receipt at
`evidence/runtime-attempt10-initial-receipt.json`. Observations include actual
1280×800 Xfce rendering, a desktop-typed file containing
`browser-acceptance-marker`, Firefox loading kernel.org, and guest-exec evidence
of UID 1000 content processes with Seccomp mode 2. Renewal lasted 73792ms.
Viewer control returned 403 and hostile input closed with code 1006; normal
disconnect closed the socket and removed the canvas. The corrected positive
path recorded zero console errors. DELETE revocation returned 200 and closed
the attachment in 3749ms. A new active session preserved the same administrator
context.

The 390px mobile screenshot shows controls fitting, but the desktop is below
the fold; scrolling and a cold-restart capture remain required. The initial
receipt is a bounded pass, not final acceptance. The subsequent cold-restart receipt below resolves the browser and persistence
gates; final deletion/drain and parent/network cleanup checks remain pending.

## Attempt 10 cold-restart receipt passed — overall run failed cleanup

`runtime-attempt10-cold-receipt.json` records an all-true second browser receipt.
Generation 2 was running with new guest boot ID
`d08c1a85-33db-412e-b38a-8a5c2cfbadaa`, replacing
`8c18db51-8db0-491c-8f08-2a063916eab3`. In the same administrator context,
the old socket was closed and the old ticket returned 409 while generation 2
was running.

Browser-typed `cat` displayed persisted `desktop-control-ok`, followed by
`cold-control-ok`; independent guest-exec `cat` confirmed the content. Firefox
visibly loaded kernel.org and retained prior profile tabs without a Welcome
screen. Cold-session renewal lasted 49774ms. Normal disconnect closed the
socket and removed the canvas. Viewer rendering passed, control returned 403
and hostile input closed with code 1006. DELETE revocation returned 200 and
closed the attachment in 947ms.

The scrolled 390×844 mobile capture (`cold-mobile`) shows the actual desktop
with no horizontal overflow. No application or noVNC console errors occurred.
Explicit negative probes generated two stale-ticket 409s, two viewer-control
403s and one 404 from root's diagnostic request for a nonexistent machine;
that diagnostic request was not a product UI request.

Both browser receipts now pass their stated boundaries. The final product stage completed, but overall cleanup failed as recorded
below; no combined acceptance pass is claimed. Browser success alone does not
establish final combined acceptance or full M3/M0–M7 completion.

## Attempt 10 final result — product stage complete, cleanup failed

The final result records overall failure and `cleanup_verified:false`, despite
`linux_product_candidate.completed:true` and stage `complete`. Generation 1→2,
home persistence, released holds, unchanged source hashes and closed browser
relay were confirmed. The final result and service log are retained evidence;
the two browser receipts remain valid bounded observations, not an overall pass.

Network recovery rejected the known `persistent-shutdown` intent family as
unknown. All seven result records were present; missing-result expiry is not
the issue. A narrow correction validating terminal records for this family is
being implemented. No correction or subsequent cleanup success is inferred.

The parent-after-attempt-10 snapshot matched baseline containers and firewall,
and no original services were missing. An additional transient
`packagekit.service` was observed and the snapshot retained; its attribution
is not established by this run. Do not report exact all-service equality or
full combined acceptance from these partial preservation observations.

## Shutdown drain correction, run 10 maintenance recovery and attempt 11

Correction `0c145240d39d30cb5e40db60c64e7b5302a41a41` received exact-source
CP-agent review with no blocking findings. Actual Linux focused hostruntime
shutdown/restart tests passed in 0.035s and the full serviceinstall suite passed
in 0.033s. Root verified 803 source hashes match; the guest image is unchanged.

Run 10 maintenance cleanup subsequently succeeded using vmctl SHA-256
`0969cea3cca24085436a5fdeb452d94afa00b9b26669a2ec27b2f404c75f84f0`.
Forwarding returned to 0, network state was preserved, and owned runtime, work,
schema, account and units were removed. The original overall-false result is
retained; maintenance recovery does not convert it into normal-cleanup acceptance.

Attempt 11 is active at `0c14524` with the same image and new binaries. Its run
ID and results are pending. This cycle must establish normal final cleanup in
addition to the browser/product checks; no final combined pass is claimed.

## Final source-validation ledger — known commands and scope

Latest reviewed product revision:
`0c145240d39d30cb5e40db60c64e7b5302a41a41`. Root verified the delivered
803-file source manifest matches. The guest image remains the r5 image identified
above; final run 11 acceptance is still pending.

| Command / check | Observed result | Scope |
| --- | --- | --- |
| `node --test internal/httpapi/desktop_ui_test.mjs` | Seven tests passed | UI socket ownership/disconnect regression; not browser acceptance |
| `go test ./internal/hostruntime -run 'TestCompletedShutdownDrain\|TestDeletedRestart'` | Linux pass, 0.035s | Focused terminal shutdown and deleted restart drain |
| `go test ./internal/serviceinstall` | Linux pass, 0.033s | Full installer package |
| `go vet ./internal/hostruntime ./internal/serviceinstall` | Passed | Latest affected source |
| Exact delivered source-manifest comparison | 803 hashes matched | Source alignment, not runtime behavior |

The test selector is recorded here; incidental invocation flags are not
reconstructed where unavailable. Earlier package durations and database results
remain individually scoped in this report. In particular, Linux passes do not
rewrite the historical Mac path/platform failures into an all-native pass.
Run 10's browser receipts and maintenance cleanup remain distinct from the
required normal-cleanup outcome of run 11.

## Attempt 11 acceptance ledger — incomplete

| Stage | Observed result | Remaining boundary |
| --- | --- | --- |
| Initial browser, `a6d624c1097b` | All-true receipt archived: rendering/input file, Firefox kernel.org and non-root content Seccomp 2; renewal 41525ms; viewer 403 and handcrafted input close 1006; disconnect closed/canvas removed; revocation 200 with closure in 3312ms; administrator console zero errors; fresh active session retained in the same auth context | Cold restart, second receipt, final deletion/drain, normal cleanup and final preservation remain pending |
| Cold browser, `a6d624c1097b` | All-true receipt archived: generation 2 running, same-admin old ticket 409 and closed old socket; browser `cat` plus independent exec confirmed persisted marker and `cold-control-ok`; UID 1000 content Seccomp 2; Firefox kernel.org with retained profile tabs; renewal 41017ms; disconnect closed/canvas removed; viewer 403, 1280px rendering and 390px mobile without overflow, hostile input close 1006; revocation 200 with closure in 1353ms; only deliberate two 403 and one 409 probes, zero app/noVNC errors | Final deletion, normal cleanup and final preservation remain pending |

## Attempt 11 final result — cleanup ordering failure

Run `a6d624c1097b` failed overall after 695.904271s with
`cleanup_verified:false`, despite a completed product stage, both passing
browser receipts and `runtime_cleanup.network_preserved:true`. The cleanup
error was `Delegated runtime children remain before helper stop`: the
`before_cleanup` hook had already stopped the helper before common cleanup
expected its delegated directories. This failure remains retained.

Harness-only correction `e3edbf12679af30e91c8c35a5b0d3d84f45ac20d`
verifies delegated cleanup before the hook and reuses that observed proof only
if the callback succeeds. CP-agent review found no blockers. Actual Linux
validation passed 20 tests in 0.044s with
`PYTHONPATH=scripts/lab python3 -m unittest test_delegated_cleanup_order test_forwarding_cleanup test_desktop_fixture`.
Root verified 804 source hashes match; product binaries and guest image are
unchanged.

Run 11 maintenance removal of leftover install files succeeded after exact
unit inode/hash matching. Forwarding was 0 and runtime/work/account were already
absent. This maintenance recovery does not rewrite the failed normal-cleanup
receipt.

Attempt 12 is active with the same products and image and only the harness
ordering correction. Its ID, browser receipts and final cleanup outcome remain
pending; no overall pass is claimed.

## Attempt 12 acceptance ledger — incomplete

Run `4443c0b7f898` has an all-true initial browser receipt archived. Initial
renewal lasted 41016ms and DELETE revocation returned 200 with closure in
4011ms. Actual control input and independent exec confirmed the marker;
UID 1000 content processes used Seccomp mode 2. Firefox loaded kernel.org,
normal disconnect closed the socket and removed the canvas, and the
administrator console recorded zero errors.

A separate viewer agent inspected actual Firefox rendering and the 390×844
mobile view without horizontal overflow, observed control 403 and hostile-key
closure 1006, and saw only the expected console 403. Retain
`run12-viewer-initial-mobile.png` and `run12-viewer-initial-render.png` as actual
rendering evidence. Exclude the early blank `run12-viewer-initial.png` from
successful-render evidence.

Cold restart, the second receipt, final deletion/drain and normal cleanup /
post-run preservation remain pending. No overall acceptance pass is claimed.

### Attempt 12 cold receipt passed — normal teardown pending

The cold receipt is all true and archived. Generation 2 was running; the old
stream was closed and the old ticket returned 409. Browser `cat` displayed the
persisted marker and new `cold-control-ok`, independently confirmed by exec.
Renewal lasted 41002ms; disconnect reached socket state 3 and removed the canvas.
Firefox launched and its actual window appeared with Xfce in the viewer browser;
UID 1000 content processes had Seccomp mode 2. The cold navigation capture was
still loading: **successful cold web navigation is not claimed**.

The viewer agent inspected the actual 390px mobile rendering without horizontal
overflow, observed control 403 and hostile input close 1006. Viewer console
entries were only two deliberate 403s; administrator console had only one
stale-ticket 409. Revocation returned 200 and closed the stream in 3044ms.
Use `run12-viewer-cold-mobile.png` for actual rendering evidence; exclude the
early blank `desktop-run12-cold-firefox.png` from rendering proof.

Private browser/tunnel cleanup is in progress under root's ownership. Normal
final teardown and overall result remain pending; both browser receipts passing
does not yet establish combined acceptance.

## Final run 12 result — bounded integrated acceptance passed

Run `4443c0b7f898` completed in 716.876261s at
`e3edbf12679af30e91c8c35a5b0d3d84f45ac20d`, with `passed:true` and
`cleanup_verified:true`. The product completed generation 1→2, home persistence,
reservation release, unchanged source and closed relay checks.
`runtime_cleanup.network_preserved:true` and the verified empty delegated
runtime children before helper stop establish the normal cleanup sequence that earlier attempts failed.

Final verification matched all 804 source hashes with zero mismatches. Owned
paths were absent, no owned network namespaces remained and forwarding was 0.
Private browsers and tunnel were closed and private authentication files
removed. Final parent containers, services and firewall exactly matched the
current baseline, with no added or missing services. Historical transient
container/packagekit observations remain separate; final equality does not
assign their cause or erase earlier drift.

Archived evidence includes `runtime-attempt12-result`, service log,
final-verification and observations, parent-final/comparison, both browser
receipts and the identified nonblank rendering images. The initial phase
qualified kernel.org navigation; cold phase proved Firefox launch/rendering and home persistence,
but its navigation capture was loading. No successful cold navigation,
independent build reproducibility or complete browser-sandbox certification is
claimed.

Earlier failed runs and maintenance recoveries remain recorded above. Their
pending statements describe those observation times; this final result closes
run 12's normal teardown, preservation and combined desktop acceptance only.
Next unblocked product work is M3-02 bounded large-file streaming through the
existing authenticated guest path, with chunk/backpressure limits, cancellation,
integrity and atomic completion. Independent-host/storage, private-preview domain
isolation, compressed-publication rollout and the broader original plan remain
open.
