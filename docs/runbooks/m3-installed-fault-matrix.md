# M3 installed fault matrix: browser, terminal, file, desktop and preview faults (LW2, LW3)

Status: **NOT DRILLED.** Reviewed source and plan only; nothing on this page
has run on an installed host, and it credits no register row. It is the
fault-matrix runbook that the [lab evidence plan](../lab-evidence-plan.md)
lists as missing for **LW2** (ordinary workflow and session/file fault matrix)
and the fault half of **LW3** (authorization, revocation and request limits).
The request-limit load half of LW3 is in the
[multi-process load test](lab-load-test.md).

It decides nothing that belongs to a human. Where a case has no committed,
pinned driver for an installed host, it says so (**MISSING**) and the case
stays open. A case never runs with an improvised, uncommitted payload.

## Why a separate installed matrix is needed

Every earlier M3 fault qualifier (13–14 Nov: gateway, node and guest-agent
crash, file-stream faults, replay, integrity and retention) ran through
`scripts/lab/service_split_smoke.py`. That tool builds its **own disposable
real-process installation**. Its docstring names `agents-cloud-m0-01`
(`scripts/lab/service_split_smoke.py:2`), but its `require_lab()` call
(`scripts/lab/service_split_smoke.py:538`) admits both pinned labs, lab02
included (`scripts/lab/lab_identity.py:6-7`). The host check is therefore not
what keeps it off lab02. What does is that the tool accepts only the isolated
`agents_cloud_test` database (`scripts/lab/service_split_smoke.py:557-559`)
and refuses to start when any installation path or the node unit already
exists (`scripts/lab/service_split_smoke.py:560-566`). Install A owns those
paths. Its fault flags are `scripts/lab/service_split_smoke.py:379-383`. It never
touches an installed release, so its results cannot qualify release N on
lab02. Never try to make it run beside install A (for example by moving
install A's paths aside). This page uses only:

- the installed units, through the reviewed M3 QGA payload pattern;
- the user CLI (`vmctl user …`, the action list at `cmd/shapebox/user.go:71`);
- the M3 browser executor and persistent workflow runner;
- the lab-only Go clients under `scripts/lab/*-client` that take an origin, a
  CA file and a CLI state directory.

## Rows this window can close

From the plan's LW2 and LW3 rows (`docs/lab-evidence-plan.md:96-97`). A row
closes only when **every** case listed for it passed with its evidence, and the
window report is merged and cited in the register row.

| Row | Cases | Driver status |
| --- | --- | --- |
| BRW-17 combined persistent workflow | W1 | exists |
| LAB-21 agent+release pair | W1 (agent version check) | exists |
| LAB-23 product relay use across restart | R1, R2 | exists for restarts; product use after restart needs a second W1 run |
| BRW-27 cold-phase Firefox navigation | Dedicated [cold navigation review](m3-cold-navigation.md) | [Offline package pinned](m3-cold-navigation.md#reviewed-cold-package). Installed run and human review of the loaded page after cold restart remain open. W1 checks only a content process on `about:blank`. |
| BRW-19 helper and browser crash | H1, B1 | H1 **MISSING**; B1 pinned, [`lw2_stream_faults.py`](../../scripts/lab/lw2-stream-fault-client/README.md), not drilled |
| BRW-21 lost response, exec/files/PTY | L1 (exec), L2 (file Commit); L3 (PTY) | L1, L2 exist; L3 pinned, [`lw2_stream_faults.py`](../../scripts/lab/lw2-stream-fault-client/README.md), not drilled |
| BRW-25 UNKNOWN branch, in-flight crash | U1 | pinned, [`lw2_stream_faults.py`](../../scripts/lab/lw2-stream-fault-client/README.md), partial only, real pending-write crash required |
| BRW-24 relay failure and stress | S1 | source pinned, [S1](m3-fault-drivers-p1-s1-v1-n1.md#s1-terminal-relay-stress-capacity-at-the-bound-brw-24), not drilled. A source stream driver also exists (`internal/streamdriver`, the soak harness's optional `stream` action; [soak runbook](soak.md#browser-stream-sessions-optional)) |
| BRW-26 browser absolute lifetime | T2 | exists (`scripts/lab/m3_fm_t2_browser.mjs`; pin in the T2 row) |
| BRW-20 guest-parser adversarial rejection | P1 | source pinned, [P1](m3-fault-drivers-p1-s1-v1-n1.md#p1-guest-parser-refuses-malformed-streams-on-its-own-brw-20), not drilled |
| BRW-18 part (crash and malformed journal; reboot cases are LW13) | J1 (node restart mid-read); J2 (malformed journal) | J1 exists; J2 pinned, [`lw2_stream_faults.py`](../../scripts/lab/lw2-stream-fault-client/README.md), not drilled |
| BRW-16 cross-project denial and live membership revocation | A1, A2 | exists |
| BRW-22 membership removal during active file I/O | A3 | exists |
| BRW-23 preview hostile guest and revocation | V1, V2 | V2 exists if the install enables preview; V1 source pinned, [V1](m3-fault-drivers-p1-s1-v1-n1.md#v1-hostile-preview-guest-brw-23), not drilled |
| BRW-14 (fixed in source; optional installed re-run) | G1 | exists for the terminal (`scripts/lab/m3_fm_g1_kill.py` and the reader in `scripts/lab/stream-close-client`; pins in the G1 row); the desktop and file-stream closes under G1 are **MISSING** |

Only score the cases in the approved scope. LAB-23 needs a second W1
after both restarts. BRW-19 still lacks the H1 driver, BRW-27 needs a
cold navigation capture and G1 covers only the terminal. Check the
[owner decisions and driver pins](#pins-of-the-b1-l3-u1-and-j2-drivers) before
including B1 or U1. The source pins alone close no rows.

## Prerequisites

| Item | Requirement |
| --- | --- |
| Window | LW1 passed: release N installed on lab02 (install A), node Ready, the release-N guest agent in the desktop candidate |
| Lab rules | Every LW window starts after M5 W6 and the M5-H9 purge. lab02 must not reboot ([M5 runbook](m5-lab02-installed-transition.md#why-lab02-must-not-reboot)) |
| Accounts | Three ordinary accounts as in [M3 fresh cycle D.4](m3-lab02-fresh-cycle.md#d4-users-projects-and-sessions): operator (target project), viewer (target project, viewer role), foreign (another project) |
| Human inputs | Mac on AC, lid open. The coordinator writes the run scope. FM-H1 applies only to H1. Apply the 14 December decisions below to B1 and U1. |
| Mac | The A.1–A.3 pre-checks of the [M3 fresh cycle](m3-lab02-fresh-cycle.md#a-pre-checks-before-each-lab-window) pass |

| ID | Human decision | Needed by |
| --- | --- | --- |
| **FM-H1** | Whether to restart the helper while a VMM runs. The default helper unit (`internal/serviceinstall/units.go:62-81`) keeps the default `KillMode=control-group`, so a helper restart kills every live VMM. The M3 node-restart payload therefore restarts the helper only when no VMM runs (`scripts/lab/m3_lab02_qga/m1-restart-node.sh:2-6`, `:10-12`). | H1 |

## Conventions

Use the [M3 fresh cycle conventions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
unchanged: `/bin/bash`, no network sandbox, the pinned `qga.py`, `upload.py`
and `parent-observe.py`, and the `compose` and `send` helpers. Every QGA
payload is committed and pinned before use. The M3 payloads named here
(`m1-restart-cp.sh`, `m1-restart-node.sh`, `observe-*.sh`) are pinned to the
M3 installation layout. Re-pin them against release N's install receipt (LW1)
in a pins PR before this window. If a path differs, that is a stop.

Evidence directory: `$TOOLS/lw2-fault-matrix-$DAY/` (`0700`), one subdirectory
per case ID. Record UTC times from the Mac (`date -u +%FT%T.%NZ`) and from
lab02 (inside each payload).

## Expected user-visible answers (the contract)

Every browser stream (desktop, terminal, file stream) ends with exactly one
typed close after the upgrade (`internal/httpapi/stream_close.go:39-54`;
operator table in [stream close reasons](../operator/stream-close-reasons.md)).
A refusal before the upgrade is an HTTP status the page cannot read (close
1006 in the browser). Preview has no typed closes: the guest application owns
its WebSocket, and every preview refusal is an HTTP answer. The cases below
pass only on the code **and** reason shown, plus the dashboard rule from that
table (retry or no retry).

| Code / reason | Where this matrix expects it |
| --- | --- |
| 1001 `server_shutdown` | R1: every open stream when the control plane stops |
| 1006 (no frame) | N2: browser tunnel drop |
| 4003 `relay_ended` | G1: desktop or file stream whose guest side closed |
| 4401 `unauthorized` | A2, A3: membership removed or role lowered during a live stream |
| 4403 `revoked` | desktop **Close access**; lapsed attachment lease |
| 4410 `ticket_expired` | T1: a ticket presented after its `expires_at` (returned at issue: `internal/httpapi/terminal.go:146`, `internal/httpapi/desktop.go:120`) |
| 4412 `generation_mismatch` | H1: a stream reopened after its machine was restarted cold |
| 4422 `session_unavailable` | G1: terminal reattach after guest-agent loss (BRW-14 fixture: `internal/httpapi/terminal_agent_loss_integration_test.go:21-35`) |
| 4503 `node_unavailable` / 4504 `node_timeout` | R2, N1: node agent restart or node↔CP partition while a stream opens or renews |
| 4000 `session_ended` | T2: terminal past its absolute lifetime |

BRW-14's source fixture fixes the still-attached terminal answer: every input,
read and resize frame after agent loss gets a `rejected` frame with
`error_code` `stale_epoch` for the old session and old epoch, with no writer
lease and no bytes. A reattach with a fresh ticket closes 4422
`session_unavailable`. No new agent adopts the old session.

## Matrix

"Inject" names the only allowed mechanism. Every injection is one-shot. Never
retry it.

### Workflow and restarts

| ID | Surface | Inject | Expected | Evidence |
| --- | --- | --- | --- | --- |
| **W1** | all (desktop, terminal, files, exec, packages, stop/start persistence) | none: the M3 step-3 runner, exactly as [M3 fresh cycle §E](m3-lab02-fresh-cycle.md#e-step-3-rerun-on-the-fresh-installation-rerun-9) with release N values | `run.sh` exits 0, `result.json` complete, cleaned and accepted; every browser check in `scripts/lab/persistent_workflow_browser.mjs` (`commonChecks`) passes | `run.pins`, `result.json`, gate and rotation logs, the guest agent's SHA-256 read in the guest equal to release N's agent (LAB-21) |
| **R1** | every open stream | `m1-restart-cp.sh` once (`scripts/lab/m3_lab02_qga/m1-restart-cp.sh:6`) | open streams close 1001 `server_shutdown`; `/healthz` 200 again within 30 s; node relay reconnects; no machine changes state; a fresh ticket reattaches the same terminal | payload output, CP `MainPID` before/after, node journal 60 s, `ss` to port `18443`, VMM list unchanged |
| **R2** | every open stream | `m1-restart-node.sh` once; it prints `helper_restart=skipped_live_vmm` when a VMM runs (`scripts/lab/m3_lab02_qga/m1-restart-node.sh:10-12`) | streams relayed by the node close 4503 (or 4504 on a pending call); the VMM PID and start time are unchanged; after the node is back, a fresh ticket reattaches | as R1, plus node `NRestarts` and identity hash unchanged |
| **LAB-23 follow-up** | all | none: a second W1 run on a new config after R1 and R2 | as W1 | as W1 |

### Guest agent, network, tickets

G1, T1 and T2 source merge: `45bd688fe7af8ee404868366d3763dd8a0e189e5` (#1022).
All four drivers also match `eb20ab6049cd81239ccfb30542890b2256d7885f` (#1067).
Run `python3 -IB scripts/lab/test_m3_fm_pins.py` before use.
The hashes cover source only. Record the built client's digest separately.
The window gates still apply and installed results remain outstanding.

| ID | Surface | Inject | Expected | Evidence |
| --- | --- | --- | --- | --- |
| **G1** | terminal (BRW-14), desktop, file stream | SIGKILL of the guest agent's main process through guest exec, by `scripts/lab/m3_fm_g1_kill.py` (SHA-256 `cb620903ca7d2ef16dab8f60bbed82ab288c3f57625eb8a235b8ad38b0603a2f`). It imports `SNAPSHOT`, `KILL` and `parse_snapshot` from `scripts/lab/guest_agent_crash_fixture.py` (SHA-256 `73e78f837ea150b13a28ce3ab95a6aa6637f6676c258024c50b3f10fcca6c70c`; `KILL` is `:29-37`), runs the snapshot through `vmctl user exec` (request `<RUN>-g1-before`), then sends the kill exactly once as `{"argv":["/bin/sh","-c",KILL,"sh",PID,STARTTIME],"env":[],"cwd":"/","timeout_ms":30000,"max_output_bytes":16384}` to `vmctl user exec … --command-stdin --request <RUN>-g1-kill --wait=true --interval 1s` (the payload shape the workflow runner uses, `scripts/lab/persistent_user_workflow.py:322`), with `PID` and `STARTTIME` from the parsed snapshot, and snapshots again (read-only, `<RUN>-g1-after-<n>`, until a new agent runs). The request names carry the run ID, so a CLI profile never replays another window's kill. The adapter drives the reader, `scripts/lab/stream-close-client` (`main.go` SHA-256 `114d67ebd089a76dc72e1796aafc06d1d8cb8b18fd91a0d9b4dacc2f7ad117af`; built at the merge commit, the build's digest is `READER_SHA256`, recorded in the receipt): it holds this run's own terminal attached across the kill, with no frame in flight from the kill until the new agent runs. Environment, `LAB_CONFIRM=--lab-confirm=G1:<MACHINE>:<RUN>` and the guest `BOOT_ID` binding are in the adapter's docstring. No driver holds a desktop or file stream across the kill (**MISSING**) | the kill exec answers `completed` or `unknown` (`scripts/lab/guest_agent_crash_fixture.py:71`) and is **not** retried; guest `NRestarts` +1, same guest boot ID; the old shell is gone; a reattach closes 4422 `session_unavailable`; only an explicitly created new terminal works | exec answer, guest snapshots before and after (the fixture's `SNAPSHOT` script, same file), browser close code: the receipt `g1-<RUN>.json`, with the reader's read of the still-attached socket (input, read and resize, each `rejected`/`stale_epoch` for the old session and epoch, no lease, no bytes) and of the reattach close |
| **N1** | streams being opened or renewed | `scripts/lab/m3_fault_psvn/n1-node-partition.sh` (source pinned, [N1](m3-fault-drivers-p1-s1-v1-n1.md#n1-nodecp-partition)): one owned nftables table `agents_cloud_drill` on lab02, dropping only the node agent's own traffic to the CP listener (match the node unit's UID, the CP address and the CP port; never the SSH or browser path), removed by the payload, with a dead-man systemd timer that removes it if the payload dies. Pattern: [resilience drills, scope](resilience-drills.md#scope-and-authority) | 4503 `node_unavailable` or 4504 `node_timeout` for new opens; no machine marked stopped from heartbeat age; after removal, reconnect with no duplicate runtime | table listing before, during and after; node journal; VMM list |
| **N2** | browser | stop the Mac's owned SSH tunnel supervisor (the M3 tunnel, a new supervisor name per window) | the page sees 1006 with no frame; after the tunnel is back, a reconnect works within the dashboard's rule | supervisor log, the page's status text |
| **T1** | terminal, desktop | `scripts/lab/stream-close-client` (`CASE=T1-terminal` or `T1-desktop`; `main.go` SHA-256 `114d67ebd089a76dc72e1796aafc06d1d8cb8b18fd91a0d9b4dacc2f7ad117af`) holds a ticket issued for this run's own terminal or desktop session until the server's clock (the issuing answer's `Date`) is 5 s past its `expires_at`, presents it, then presents it once more. No other ticket of the project (terminal) or of any desktop may be issued in that window: an issue purges expired tickets (`internal/machines/terminal_ticket.go:54`, `internal/machines/desktop_ticket.go:63`), and a purged ticket closes 4401 | 4410 `ticket_expired`; the ticket is not consumed by another session | the receipt `t1-terminal-<RUN>.json` or `t1-desktop-<RUN>.json`: both presentations' close (4410 again, not 4411 `ticket_used`, shows the first did not consume it) and the cleanup (a fresh ticket attaches and the shell closes 4000; the desktop session is revoked) |
| **T2** | terminal (BRW-26) | `scripts/lab/m3_fm_t2_browser.mjs` (SHA-256 `2e3a82cefcbb53bebcce24e8fead9c84949ef263c4902b4f1f8e4e53c40fefc4`): headless Chromium on the dashboard, as the operator, opens New shell (the dashboard's spec: 3600 s lifetime) and holds the page until the stream ends, then watches it 60 s more. It refuses unless the machine's idle policy is 0 s idle and no maximum runtime (terminal reads are passive) and the CLI session outlives the hold. Chromium accepts only the leaf key that Node verified against `CA_FILE` | 4000 `session_ended`, no automatic retry | the receipt `t2-<RUN>.json`: the socket's close code, reason and time against `expires_at`, the status text, New shell and Reconnect, and the sockets and ticket requests after the close |

### Crash, lost response and UNKNOWN

| ID | Surface | Inject | Expected | Evidence |
| --- | --- | --- | --- | --- |
| **H1** | terminal and desktop on a running machine (BRW-19 helper) | **MISSING** payload; needs FM-H1. Under the default unit a helper restart kills live VMMs | typed machine failure, never a silent cold boot; streams close 4503 or 4412; VMM exit class journaled; recovery only through typed commands | — |
| **B1** | browser (BRW-19 browser) | `lw2_stream_faults.py` `CASE=B1` ([driver](../../scripts/lab/lw2-stream-fault-client/README.md#cases)), during a dedicated W1 run on a new config: one `SIGKILL` of the executor container's Chromium main process (checked by PID and start time) while the adapter is in `desktop_renewal`, the open control stream; the driver refuses unless that phase's runner request names this project and machine | a fresh attach succeeds immediately or after a busy response. Verify expiry separately as specified below | receipt `B1-<RUN>.json`: kill time, each probe attempt's time and close, `release_path`, the adapter's failure record (stage, classification) |
| **L1** | exec (BRW-21) | kill the `vmctl user exec … --request lw2-l1` client process after the request is sent; run the same command with the **same** `--request` once | the second run returns the original result (exact replay), with one side effect (marker count 1) | both CLI outputs, guest marker count |
| **L2** | file stream Commit (BRW-21) | `scripts/lab/file-stream-fault-client` (uploads, sends Commit, never reads the reply; input at most 1 MiB), through the tunnel with `--origin https://127.0.0.1:18443`, `--ca-file`, `--state-dir`, `--project`, `--machine`, `--request`, `--input`, `--name`. After `commit_sent`, use an independently authorized, read-only control-plane observation scoped to this project and machine to confirm `committed` for the same transfer ID, command and descriptor (see [the fixture observer](../../scripts/lab/file_stream_fault_fixture.py#L95-L106)). Stop if this observation is unavailable. Send the exact line `close\n` (including the newline) to the fault client on stdin. EOF alone fails. Require `closed_without_reply` with that ID and exit 0. Then replay once with `shapebox user file-upload` and the **same** `--state-dir`, `--request`, `--input` and `--name` (an exact retry returns the committed transfer without streaming: `cmd/shapebox/user_file_stream.go:112-115`), and read it with `shapebox user file-transfer --transfer-id <ID from commit_sent>`. (`shapebox user file-result` is the older `file-put`/`file-get` path and does not apply) | one file with the exact digest, no duplicate; the replay reports phase `committed` with a committed receipt | client JSON, replay JSON, digest in the guest |
| **L3** | PTY (BRW-21) | `lw2_stream_faults.py` `CASE=L3`: the client sends one marker input and is `SIGKILL`ed before it reads the reply; a fresh ticket reattaches and sends the **same** frame once | same terminal and epoch, the pending sequence already consumed on reattach (the input ran, its reply was lost); the replay is answered `running` with the next sequence; the marker holds exactly one byte (one side effect); the terminal closes 4000 `session_ended` | receipt `L3-<RUN>.json`: send and replay stages, sequences, marker count, guest boot ID before and after |
| **U1** | terminal (BRW-25) | `lw2_stream_faults.py` `CASE=U1`: a raw tty with no reader (`exec sleep`) and inert 4 KiB input frames until the guest's PTY write cannot complete within its bound (`internal/guestprotocol/pty_linux.go:301-357`) | an explicit UNKNOWN answer, no automatic replacement input or shell: that frame answers `unknown`/`outcome_unknown` and closes 4422 `session_unavailable`; a reattach shows the same session and epoch with the sequence consumed; the exact retry answers UNKNOWN again | receipt `U1-<RUN>.json`: frames accepted, each answer and close, guest boot ID before and after |
| **J1** | file-stream read spool (BRW-18) | `scripts/lab/file-stream-replay-client` (same `--origin`, `--ca-file`, `--state-dir`, `--project`, `--machine` each time): `--mode prepare --request <name> --name <guest file larger than one chunk>` prints the transfer ID; then `--mode partial --transfer-id <ID>`; then R2; then `--mode read --transfer-id <ID>` and `--mode release --transfer-id <ID>`. Every mode but `prepare` refuses `--request` and `--name` (`scripts/lab/file-stream-replay-client/main.go:85-104`) | the spool replays from its journal; `read` prints `streamed` with the descriptor's size and SHA-256; `release` prints `released` and frees the hold | client JSON per mode, node journal |
| **J2** | file-stream journal (BRW-18, [BRW-80](../security/findings-register.md#brw-80)) | `lw2_stream_faults.py` `CASE=J2`, on a new fixture machine deleted afterwards: a 64 KiB PUT staged to `prepared`, then one guest exec writes a truncated `commit.json` into that transfer's journal, then one Commit; then one Release of that transfer and a new 4 KiB PUT (stage and Commit) on the same machine | typed refusal, no partial file adopted, then recovery: Commit refused with a typed code; the transfer is not `committed`; no file in `/data/workspace`; the truncated record has left the journal (the four prepared records remain) and `/data/.agents-cloud-file-stream-quarantine/<transfer>` holds exactly that record and its evidence (`torn_record.commit.json.<16 hex>` and `….json`); Release answers `released`; the new PUT commits (`committed` receipt) and its file is present | receipt `J2-<RUN>.json`: stage, writer, Commit, Release and recovery answers, journal and quarantine names and modes (never contents), target absence and the new file's presence |
| **P1** | guest parser (BRW-20) | `scripts/lab/m3_fault_psvn/p1-guest-parser.sh` (source pinned, [P1](m3-fault-drivers-p1-s1-v1-n1.md#p1-guest-parser-refuses-malformed-streams-on-its-own-brw-20)): malformed streams sent directly to the guest bridge | the guest refuses independently of the gateway | payload JSON, guest `/data` listing |
| **S1** | terminal relay stress (BRW-24) | `scripts/lab/terminal-stress-client` (source pinned, [S1](m3-fault-drivers-p1-s1-v1-n1.md#s1-terminal-relay-stress-capacity-at-the-bound-brw-24)). The source driver `internal/streamdriver` records close categories for a soak-style run | the stress project held to its share of the node's terminal relay: its streams wait, none closes (no 4429, BRW-81); other projects' streams continue | client receipt |

### Authorization and revocation (LW3)

| ID | Surface | Inject | Expected | Evidence |
| --- | --- | --- | --- | --- |
| **A1** | all routes (BRW-16) | the foreign account requests the target project's machine, exec, exec-job, terminal, desktop, file and preview routes (W1's `foreign` profile) | HTTP 403/404 from every route class, indistinguishable for foreign and unknown resources; no stream opens | status code per route class |
| **A2** | terminal and desktop (BRW-16) | use `shapebox user member-remove` on the terminal operator during control and on the desktop viewer during view, in separate cases, as in [project membership](project-membership.md) | the open stream closes 4401 `unauthorized`; the next ticket request is refused | close code, refusal status, time from removal to close |
| **A3** | active file transfer (BRW-22) | remove the uploading operator with `shapebox user member-remove` or demote that operator to viewer with `member-set` during a large `shapebox user file-upload` | the transfer ends refused; no partial file is committed; the revocation latency is recorded | CLI output, guest file absence, latency |
| **V1** | preview (BRW-23 hostile guest) | `scripts/lab/preview-hostile-fixture` in the guest and `scripts/lab/preview-hostile-client` (source pinned, [V1](m3-fault-drivers-p1-s1-v1-n1.md#v1-hostile-preview-guest-brw-23)) | each case's gateway answer, as defined on that page | client receipt, fixture hit counters |
| **V2** | preview (BRW-23 revocation) | member removal during an open preview, on an install with the preview listener ([loopback origin](m3-loopback-origin.md)) | the preview gateway refuses the next request with an HTTP status; no guest content after removal | status codes, times |

W1 checks the foreign machine listing and terminal and desktop denials.
It does not compare every A1 route with an unknown resource. Record
both responses for each route. W1's desktop session deletion also
does not exercise the A2 membership change. Use a separate administrator
for membership changes and restore the target roles before the next case.

For enabled A1 routes use [observeNativeA1Denials](../../scripts/lab/m3_fm_a1_observer.mjs)
with the verified foreign page, scope and an independent gateway
response reader. The observer uses the same document throughout and
requires 403 on all 28 requests. Terminal reads use the session CSRF
token and browser-generated fetch metadata. Supply a reader accepting
`(page, request, signal)` that returns the original denial row for the
just-failed upgrade, including its scope, method, path and protocol.
Correlate it once to the authenticated session and attempt. Honor the
five-second cancellation signal. A browser error without the gateway
response is inconclusive. The loopback CI reader is test-only. Never
install its capture endpoint on the control plane.

For independent captures including masked 404s use [observeA1Denials](../../scripts/lab/m3_fm_a1_observer.mjs)
in the authorized foreign profile. Independently confirm the owner resources,
generation and the absence of the comparison IDs. Provide a same-page capture
callback for each requested method, path and protocol. Preserve the original
status, JSON media type and raw error text without following redirects.
Record whether a stream opened. Bind each row to the receipt, origin,
generation, foreign user and foreign project. A masked 404 also requires a
successful owner control on the known route. Use the same receipt, origin,
generation, path, method and protocol with the owner identity. Record
`opened: true` only for an owner WebSocket upgrade with status 101.
Owner HTTP reads and ticket requests require `opened: false` and status
200 and 201 respectively. Keep raw captures private.
The observer checks the login and project memberships around each capture
and compares 14 pairs. A1 and A2 require the session and project responses
to come from the expected URL with JSON content type. Both check the
page origin and service worker control before fetching and after reading
the body. Discard the observation if the document changes or comes under
service worker control at either check. The offline comparator alone cannot
verify the login.
Neither helper provisions resources or grants installed acceptance.

The separate [A2 Chromium fixture](../../scripts/ci/a2-gateway-browser.mjs)
uses a simulated node and idle native sockets. CI builds `shapebox`
beside `httpapi.test` from the same source. The Go coordinator logs in
with a separate private CLI profile and uses conditional `member-remove`
and `member-set` commands over loopback HTTPS. It checks each CLI receipt
against the operation committed under its persisted request key. It
requires a matching removal and current absence before restoration. Require an unsolicited
4401 within ten seconds of invoking removal, a refused ticket and the
same login before and after restoration. Dashboard inventory polling can
dispose a panel before gateway reauthorization, and the terminal panel
issues reads. A client close cannot demonstrate idle gateway revocation.
The installed dashboard and administrator CLI rehearsal remains open.

For a separate [dashboard and CLI regression](../../internal/httpapi/gateway_browser_membership_integration_test.go),
use the [same private binary pair and browser setup](../../scripts/ci/README.md#customer-preview-browsersh)
with disposable loopback PostgreSQL. From the repository root run

```sh
(cd internal/httpapi && SHAPEBOX_A2_DASHBOARD_BROWSER=1 "$BIN/httpapi.test" \
  -test.v -test.timeout=3m -test.run='^TestA2DashboardBrowser$')
```

Require explicit passes for `terminal`, `desktop` and `interrupted`.
The shipped dashboard issues terminal reads. For desktop, the observer
waits for a successful inventory refresh and the next normal poll before
removal. Both cases require a server close, ticket refusal and the same
login after restoration. The interrupted case withholds the removal
receipt from the observer and checks restoration independently.
The node and guest are simulated. Keep these results separate from
idle timing and installed acceptance.

For A2 use the [browser observer](../../scripts/lab/m3_fm_a2_browser.mjs)
only in an approved fixture window. Prepare a fresh dashboard page under
W1 TLS and session checks with `socketObserver` installed before navigation.
Select the verified project, machine and generation. Open the Terminal
panel or View desktop panel. Leave New shell or Connect to the observer.
Call `observeMembershipRemoval(page, request, removeMember)` with the
HTTPS origin, project_id, machine_id, generation, user_id, surface
(`terminal` or `desktop`), a fresh 32-character lowercase hex receipt_id
for this case and clock_error_ms. Measure the error bound between the
browser host and database, including timestamp precision. The observer
accepts up to one second and requires the coordinator on the browser host.

The separate administrator callback takes project_id, user_id and
expected_role. Run the conditional member-remove command once with a
fresh request key and bounded runtime. Return its decoded receipt.
Reconcile an uncertain reply with [`member-remove-receipt` or
`member-set-receipt`](project-membership.md#check-an-uncertain-membership-change)
using the original request and spec. Require a matching removal receipt
and current absence before restoring the original role with expected_role
`absent`, including after any observation failure. Verify restoration
independently. Stop on unresolved outcomes or concurrent changes. Keep
administrator state outside the browser.

Record invocation-to-close time as an upper bound and the signed
difference from the database receipt time with the clock error bound.
The receipt precedes commit, so neither measures exact commit latency.
Retain the private correlation record and independent restoration proof.
The synthetic cases grant no installed credit.

For A3, confirm that data reached staging before changing the role and
that commit had not started. The [loopback demotion test](../../internal/httpapi/file_stream_integration_test.go)
checks that an idle upload closes with 4401, the next ticket and commit
return 403, and the same login retains viewer access. Its simulated
receiver cannot verify the guest filesystem. Check the destination in
the installed guest even when the CLI reports failure.

### Rehearse A2 over a private socket

Use the [administrator helper](../../scripts/lab/m3-fm-a2/main.go)
only with a disposable project and an approved test window. It needs a
dedicated, trusted workstation and a separate, authenticated browser
account. There is no network listener. The helper is excluded from
release builds.

First exercise the [loopback pair](../../internal/httpapi/gateway_browser_private_integration_test.go)
in the same setup as the dashboard regression. Use matching binaries and
a private executable temporary directory. From the repository root run

```sh
go build -tags integration -o "$BIN/m3-fm-a2" ./scripts/lab/m3-fm-a2
(cd internal/httpapi && SHAPEBOX_A2_PRIVATE_BROWSER=1 "$BIN/httpapi.test" \
  -test.v -test.timeout=3m -test.run='^TestA2PrivateBrowser$')
```

This checks both surfaces, the actual child processes, both database
receipts and the final role against a simulated node. Require both named
subtests to pass. Skips provide no evidence.

For an installed rehearsal prepare a fresh, canonical absolute directory
owned by the administrator with mode 0700. Use a separate machine or
account for any unrelated work. Stage a reviewed `shapebox` executable
(0700), the reviewed control-plane CA in `ca.pem` (0600), and a new
`admin` CLI state directory (0700). Log in through the normal administrator
CLI with that state, origin and CA. Keep its credentials off the browser
channel. Verify a separate enabled owner and an ordinary member with
operator access for terminal or viewer access for desktop. Pause other
membership administration until reconciliation finishes.

Write `plan.json` (0600, at most 4096 bytes). The following illustrates
the exact key order. Preserve the order and types, replace every placeholder
and review the SHA-256 of the completed bytes independently. The scope
string is fixed. Keep the plan and all files in this directory private.

```json
{
  "scope": "disposable-membership-rehearsal-v1",
  "expires_at": "<UTC RFC3339 time>",
  "admin_id": "<administrator>",
  "cli_sha256": "<reviewed CLI digest>",
  "ca_sha256": "<reviewed CA digest>",
  "remove_request": "<fresh request name>",
  "restore_request": "<different fresh request name>",
  "request": {
    "origin": "https://control.example.invalid",
    "project_id": "<disposable project>",
    "machine_id": "<running machine>",
    "generation": 1,
    "user_id": "<ordinary user>",
    "surface": "terminal",
    "receipt_id": "<fresh case identifier>",
    "clock_error_ms": 100
  }
}
```

Use distinct nonzero 32-digit lowercase hexadecimal identifiers and request
names. Use 64 lowercase hexadecimal digits per digest. Set expiry three to
thirty minutes ahead, before the administrator session expires. Set the
observed generation, surface and measured clock bound explicitly. The
example numbers confer no permission to assume a bound.

Have a trusted local supervisor create a fresh Unix stream socket pair.
Give the administrator process one endpoint on descriptor 3 and the W1
browser worker the other on descriptor 3. Close the supervisor's copies.
Do not pass extra descriptors, secret environment values or the private
directory to the browser. Run the pinned administrator binary with only
the absolute directory and reviewed plan digest as arguments. From the
preselected W1 panel in the browser worker, call
[`observeA2OnSocket(page, request)`](../../scripts/lab/m3_fm_a2_channel.mjs)
once with its independently approved request. The
[exchange](../../scripts/lab/m3_fm_a2_exchange.mjs) checks the selected
scope and original login and uses different challenges before removal
and after restoration. Never select targets from a browser reply.

The administrator exclusively creates `claimed.json` before starting and
`result.json` after the attempt. Allow two minutes for the observation,
five seconds for removal lookup and 45 seconds for independent cleanup.
Keep the supervisor alive through cleanup even after a browser failure.
Require both processes to succeed, `verified` to be true for the reviewed
plan digest, both receipts, the expected timings and independent operator
confirmation of the original role. A missing result or unconfirmed receipt
is inconclusive. Keep the claim, result, profile and CLI request records
private for reconciliation. Never reuse the directory or repeat a mutation
after a failed exchange. Follow the
[uncertain-change procedure](project-membership.md#check-an-uncertain-membership-change)
and stop on any concurrent change. Installed acceptance still requires the
reviewed W1 environment and independent evidence for all matrix rows.

## Procedure

For L2 and J1, build the clients and CLI from the same reviewed revision
and record their digests. Keep the same state directory and login throughout
each case. The fault client holds the profile lock until it closes. A second
login cannot read that transfer, even for the same user. Wait for the fault
client to exit before the L2 retry. Older strict CLI readers can reject the
new saved request fields. J1 requires exactly one saved prepared download
matching the ID, input, command and descriptor before continuing. If the
record is missing or ambiguous, preserve the profile and stop.

1. Pre-checks A.1–A.4 of the M3 fresh cycle (power, port 18443, Docker, lab02
   and parent baseline). Write the lab-gate file `closed: LW2 in progress`.
2. Run **W1**. If it fails, stop the window: settle, report, run nothing else.
3. Run **A1**, then **A2** and **A3** with fresh fixture machines.
4. Run **L1**, **L2** and **J1** on one running fixture machine.
5. For **G1**, the pinned driver covers only the terminal on a fresh
   machine. Record the desktop and file-stream portions as missing.
   A terminal receipt cannot close either of those portions.
6. If **S1** is in the approved scope, use the [pinned stress client](m3-fault-drivers-p1-s1-v1-n1.md#s1-terminal-relay-stress-capacity-at-the-bound-brw-24)
   with a separate observer project on the same node. Require `share_held`,
   completed calls on every stream and no closes. Preserve the receipt and
   observer latency. A soak summary alone cannot satisfy S1.
7. Run **R1**, then (after `observe-settled.sh` shows the node Ready) **R2**,
   each with a terminal, desktop and file stream open. Then N2.
8. Run the LAB-23 follow-up: a second W1 on a new config (never a second
   `run.sh` on the same config).
9. Settle: `observe-settled.sh`, `observe-tunnel-closed.sh` and
   `observe-window.sh` for the window; the parent comparison.

Cases marked **MISSING** are skipped and reported as `not run: driver
missing`. They are never replaced by an improvised command.

## H1 synthetic evidence review

Run `python3 -IB scripts/lab/test_h1_evidence.py` for the
[synthetic examples](../../scripts/lab/test_h1_evidence.py). The
[offline reviewer](../../scripts/lab/h1_evidence.py) accepts one JSON
document of at most 32 KiB on stdin. Exit zero means internal consistency
only. Both `h1_qualified` and `execution_authorized` remain false.

This example covers two upgraded streams closing with 4503 and
`node_unavailable` after loss of the helper. It checks applied machine
observations, a separate VMM exit classification and an explicit
recovery receipt. A dead helper may leave no such journal evidence.
A 409 response cannot replace it. The optional cold start requires a
completed stop, released compute and a retained reservation on the
original machine. Reopening an old session after a generation change
uses 4412 and `generation_mismatch`. The examples cannot check actual
restart admission, prove observation completeness or establish cause.

H1 still needs FM-H1, an approved installed driver and evidence from
the same running machine. The synthetic reviewer collects no live data.

## Stop conditions

The [M3 fresh cycle's general stop conditions](m3-lab02-fresh-cycle.md#conventions-for-every-phase)
apply: a payload exiting non-zero or printing `refused:`, `check_FAILED`,
`UNEXPECTED_ACCEPT` or `*_FAILED`; a boot ID change or `reboot-required`; an
unequal parent comparison; a changed pin, hash or ID; an uncertain mutating
outcome. Also stop when:

- a close code or reason differs from the expected row (record it; do not
  rerun the case);
- a second runtime of one machine appears (`ps` shows two VMMs for one
  machine);
- a machine changes state without a typed operation;
- `4429 capacity` appears in any case, including S1 after BRW-81;
- the Mac sleeps during a case (`pmset -g log`).

## Teardown

Delete every fixture machine through `vmctl user delete` and wait for
`deleted`. Remove the viewer's and foreign account's sessions
(`vmctl user logout`). Verify with `observe-settled.sh`: no VMM, no TAP, no
fixture cgroup and zero machine holds. Install A stays for LW3–LW14. Write
`open: <outcome> (<UTC>)` to the lab-gate file.

## Report

`docs/reports/lw2-fault-matrix-<DAY>.md`, one PR against integration, with:
release N commit and binary SHA-256s; the guest agent SHA-256 read in the
guest; per case: injection time, the exact command or payload hash, the close
code and reason, journal ranges, the replay outcome, the leak check; the
**MISSING** cases listed as not run; the parent comparison. It states what it
does not establish (one host, nested VM, test signing key). It does not edit
the tracker or the register; the row updates are a separate reviewed PR.

## Observing a disposable gateway exit for BRW-25

The [host observer](../../scripts/lab/m3_pending_write.py) is an offline
component for a future drill. It has no installed caller and sends no
signals. The existing gateway drill's unanswered frame and the U1
timeout receipt both lack a guest observation of a pending write.

The fixture must retain the original gateway child handle from launch.
Call `before_exit` with that live child, the guest boot ID, the digest
from [guestpty.Request.SHA256](../../internal/guestpty/contract.go) for
the exact inert input, and an absolute host monotonic deadline in
nanoseconds. After the first probe reply the observer must still see
the child alive. Refusal ends the attempt before injection. After the
fixture has confirmed the same child's exit, invoke the returned callback
once, before replacement. It checks the child's SIGKILL status before
requesting another sample with a fresh challenge. Even a failed callback
consumes the observation. The observer uses the earlier of the caller's
deadline and one second from the first check. A late reply cannot count.
The probe must itself honor that deadline.

A [test-only guest probe](../../internal/guestprotocol/pty_write_probe_linux_test.go)
distinguishes a blocked writer from a queued retry on a private Linux PTY.
See the [offline results](../reports/m3-terminal-desktop-review-2026-12-14.md#binding-a-probe-to-one-write-invocation).
An independent installed probe is still missing. It must sample the actual
[PTY write](../../internal/guestprotocol/pty_linux.go) after each challenge
and bind both observations to the same invocation using a unique
`write_id`, guest boot ID and request digest. A consumed sequence alone
is insufficient because the manager advances it before writing. Retain
only private identifiers and timing, never a writer lease or input bytes.
The observer cannot authenticate a probe, detect fabricated samples or
prove the write stayed pending. Its host timestamps record observation
order, not the kernel's exact exit time.

The [tests](../../scripts/lab/test_m3_pending_write.py) use a disposable
Python stdin reader and synthetic probe replies. No installed service,
guest or browser participates. A future run still needs authenticated guest observations,
reviewed driver pins, independent recovery observations and cleanup.

### Private pipe rehearsal

The optional `PipeProbe(send_fd, receive_fd)` adapter can supply the probe
callback to `before_exit`. The caller must provide two dedicated anonymous
pipes to an independently trusted peer. Set only the host's request writer
and reply reader to nonblocking mode. Keep the descriptors open and
exclusively owned until the attempt ends. Close all ends on cleanup and
discard the pair after any failure. The adapter opens no guest connection.

The peer reads one 64-character lowercase hexadecimal challenge followed
by LF, samples the write and returns one line of at most 512 bytes
including LF. Use Go's `json.Marshal` on the five-field string map returned
by the [test probe](../../internal/guestprotocol/pty_write_probe_linux_test.go).
No other bytes belong on that channel. Repeat once for the second
challenge. Preloaded bytes, partial frames at the deadline, duplicate keys,
unexpected fields and stale challenges invalidate the attempt. The host
uses the same monotonic cutoff for both exchanges.

### Comparing private observer and probe records

For an offline rehearsal, retain the host callback result as one
`record_line(result)` and the peer's two reply lines in order, including
both final LF bytes. Keep the two records private and pin each SHA-256
independently at capture. Omit the rehearsal setup line. The observer
records `probe_pair_sha256` over the ordered reply bytes and `cutoff_ns`
on the host monotonic clock. Older records lack this comparison.

Call `review_pair` in the [observer](../../scripts/lab/m3_pending_write.py)
with the original host and peer bytes, their `report_sha256` and
`transcript_sha256`, and the separately recorded `old_pid`,
`guest_boot_id`, `request_sha256` and original host `deadline_ns`.
It rejects changed order, repeated challenges, mismatched writer
identities, inconsistent timestamps and any claim of installed credit.
Its result checks consistency only. A transcript reconstructed from
the host log cannot replace an independent peer record. Neither the
observer nor this comparison authenticates the peer or establishes that
the write remained pending between observations. Keep the installed
drill on hold.

The [Python tests](../../scripts/lab/test_m3_pending_write_pipe.py) use
synthetic replies. The [Go test peer](../../internal/guestprotocol/pty_write_pipe_test.go)
also runs that observer in an isolated Python interpreter. Before the
two challenges, a private setup line carries the expected boot ID,
request digest and invocation ID from the test. This setup applies only
to the rehearsal. Use Python 3 and a full checkout from the repository root.

```sh
SHAPEBOX_TEST_PTY_WRITE_PROBE=pipe go test -count=1 -race \
  -run '^TestPTYProbePipe(Synthetic|Refusals)$' ./internal/guestprotocol
```

On disposable Linux, the following variant uses a real blocked write
on a private raw PTY. It samples the same writer for each challenge
while an identical retry waits. The original 750 ms observation bound
includes Python startup. Setting the variable to `1` instead runs the
original Go-only test.

```sh
SHAPEBOX_TEST_PTY_WRITE_PROBE=pipe go test -count=1 -race \
  -run '^TestPTYWriteProbe$' ./internal/guestprotocol
```

In both opt-in Go tests, the peer copies its two encoded replies into
memory as it writes them. Python acknowledges completion of the timed
observation with a single `!` after the two challenges. This marker belongs
only to the test harness. During test cleanup Go sends the SHA-256 and
the original reply bytes through a separate inherited pipe. Python
compares them with its host record using `review_pair`. A refusal fails
the Go test. The Linux test checks the 750 ms bound and finishes both
PTY operations before this transfer. The two-second process deadline
includes transcript review.

Both pipe variants simulate process status. Matching the wire format
does not authenticate a peer or prove a write was pending at a service
exit. No installed drill is enabled by these tests.

## Review of the U1 timeout receipt

Use the [read-only reviewer](../../scripts/lab/m3_u1_review.py) on a private
copy of the original receipt. Supply the receipt digest recorded at capture,
the intended run, project, machine and guest boot ID, and the two binary
hashes recorded at preflight. Keep those values independent of the file
under review. From the repository root run

```sh
python3 -I -B scripts/lab/m3_u1_review.py "$RECEIPT_SHA256" "$RUN" "$PROJECT" \
  "$MACHINE" "$GUEST_BOOT_ID" "$CLIENT_SHA256" "$VMCTL_SHA256" \
  < "$EVIDENCE/U1-$RUN.json"
```

A zero exit verifies internal consistency against the supplied pins.
The reviewer expects this driver version's exact JSON encoding and a new
terminal starting at sequence one. One setup frame precedes the accepted
fill frames. The first UNKNOWN consumes the next sequence. Both UNKNOWN
responses must close with 4422, both later attachments must report the
same session and epoch, and final closure must use 4000. The boot probes
must succeed on both sides. A mismatch requires review of the original
records. Do not retry the injection to repair a receipt.

The [offline regression](../../scripts/lab/test_m3_u1_review.py) uses the
pinned driver with fake executables. Even its success receipt passes
these consistency checks. The output always leaves crash verification,
pending-write proof and BRW-25 completion false. A real drill still needs
independent evidence identifying the installed process and guest PTY,
showing that the same write was pending across the confirmed exit and
checking recovery and duplicate suppression. U1's timeout and close codes
cannot establish those facts.

## Pins of the B1, L3, U1 and J2 drivers

Source merge: `fec02d80751941f5ba0ff022734545b9dc7211bc`.

Run `python3 -IB scripts/lab/test_lw2_stream_fault_pins.py` before use.
These pins confer no installed evidence or authority to run. Build the client
at LW1 and record its SHA-256 as `CLIENT_SHA256`. The gates above still apply.

| File | SHA-256 |
| --- | --- |
| `scripts/lab/lw2_stream_faults.py` (Mac-side driver) | `a6c86ae1308197374a62070a592a5b88132169c61a6b5993cc26cc651b58fdeb` |
| `scripts/lab/lw2-stream-fault-client/README.md` | `ba57dfc48212661b5e82fb29db62faf5acfdb0ec9be7d4317dd59b172874fad3` |
| `scripts/lab/lw2-stream-fault-client/api.go` | `0562979c3e9295f9a03db7dd4c0c758456391356a00de01820ec0847f06ba902` |
| `scripts/lab/lw2-stream-fault-client/desktop.go` | `275ce70c621ed2d936cd416b5100300e66de8201ff0af54e5d3d0a4027d61ee5` |
| `scripts/lab/lw2-stream-fault-client/files.go` | `fff8b693984c7f208640d355fd6498d9f0a8d2c4f7fe69e3da3d5412b27cc1ee` |
| `scripts/lab/lw2-stream-fault-client/main.go` | `69bd3d493a86e32035b34f5d7897712ca666622575d778702abc14aa8860be50` |
| `scripts/lab/lw2-stream-fault-client/terminal.go` | `be23b9b694b59476dbbac3b575a9f436b148491fb206c37ba896f7585aed76dc` |
| `scripts/lab/lw2-stream-fault-client/main_test.go` (tests) | `30b5f7e7108c5a22a119539adafdbb2df2371a8de7974931489c5dcbd87f4183` |
| `scripts/lab/test_lw2_stream_faults.py` (tests) | `ae6ab3edc22a7f6e8edfa720c8ffb7724259b291fb2f74b90c58d41b4a4c0f42` |

Owner decisions for these drivers, 14 December 2026

- **Q-U1.** Require a real service crash during a pending write in a
  disposable drill. The U1 blocked write demonstrates the UNKNOWN branch.
  It cannot close BRW-25 by itself. Retain proof the write was pending
  when the identified service exited and verify the outcome after recovery.
- **Q-B1.** Use a separate disposable W1 run and config for B1. Expect the
  browser run to fail. Retain its own machine identity for scoped teardown
  and prove cleanup. Keep the W1 and LAB-23 success runs separate.
- **Q-B1b.** A first attach that succeeds immediately counts as recovery.
  Record `release_path` and test lease expiry separately. Immediate
  release supplies no evidence that the lease expired. Record the server
  lease deadline independently. Require a 4409 refusal before that deadline
  and success afterward with no intervening renewal or explicit release.
  Ticket expiration in T1 is a separate condition.
- **Q-J2.** Moot since the BRW-80 recovery: the engine quarantines J2's
  truncated record with typed evidence, Release frees the transfer and the
  machine takes new transfers, so J2 now drills the recovery instead of
  deleting the machine to clean up ([BRW-80](../security/findings-register.md#brw-80)). The
  fixture machine is still deleted afterwards, as for every fault fixture.
