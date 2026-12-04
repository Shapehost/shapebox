# OPS-36 node CA replacement: container drill (2026-12-04)

Finding: [OPS-36](../security/findings-register.md#ops-36). Procedure under test:
[node CA replacement](../runbooks/node-ca-replacement.md) (#720). Harness:
`scripts/lab/ops36_node_ca_drill.sh` with its helper
`scripts/lab/ops36_node_ca_drill_tool.go`.

**What this is.** One disposable `golang:1.27.3` container on the lab host, started by the
guarded lab runner with its own throwaway PostgreSQL 16.16 container (`LABCI_PG=1`). Inside it:
`control-plane`, `vmctl`, `node-agent` and `control-plane-recovery` built from the commit under
test, one control plane serving TLS on `127.0.0.1`, and up to five `node-agent` processes. Each
node has its own state directory. PostgreSQL 16 client tools came from the PGDG apt repository.
Nothing touched lab01, lab02 or any installed control plane. The containers and the network were
removed when the run ended (checked on the lab host).

**What this is not.** No helper, runtime, VM, systemd unit, installer plan, forwarding or
publication backend. The nodes heartbeat and rotate, but never qualify. So they have no capacity
specification and no machines. Rotations that the running agent would make 15 minutes before
expiry were forced with `node-agent rotate`. The runbook's waits of "one hour later" were
replaced by an immediate `rotate`. The "old" CA was made by the drill helper with the same
certificate shape as `nodepki.CreateCA` and a 3-hour lifetime, because `vmctl node-ca-init` only
makes one-year CAs. The cliff phase used a 62-minute CA. The new CAs were made by
`vmctl node-ca-init`, as the runbook says.

## Runs

| Run | Commit | Lab run | Result |
|---|---|---|---|
| 1 | `8d637f34` | `ops36-drill1`, 2026-12-03 23:59Z–2026-12-04 00:09Z | 9 differences: 6 were harness expectation errors (refusal steps marked inverted), 1 a harness number-format bug (`3.15e+07`), 2 real (drain and cordon `conflict`, below). Runbook corrected |
| 2 | `9238c1ac` | `ops36-drill2`, 2026-12-04 01:16Z–01:26Z | **115 checks, 0 differences** after the harness fixes and the runbook corrections |
| 3 | `39a30b3c` | `ops36-drill3`, 2026-12-04 02:29Z–02:38Z | **115 checks, 0 differences** after the §7 source-CA case was made stricter (the mutation check below) |
| 4 (review) | `04133a82` | `rv907-drill`, 2026-12-04 06:13Z–06:23Z | **115 checks, 0 differences**, reproduced by the independent review of #907 |
| 5 (review) | `7d465be7` | `rv907-drill-fix`, 2026-12-04 07:23Z–07:32Z | **136 checks, 0 differences**, `complete=yes`, exit 0, with the review's harness hardening: a run that stops early or skips a phase now exits non-zero (`RESULT … complete=no`), missing PostgreSQL 16 client tools or openssl is a difference instead of a silent skip, and each of 20 refusal steps also checks the refusal text the runbook cites (the 21 new `CHECK` lines) |

The run's full output is the lab runner's log for `ops36-drill2`. It holds no key, ticket,
password or bundle content: only exit statuses, public CA hashes, node IDs of the disposable
installation, and command output.

## Results by runbook section (runs 2 and 3)

Every line is one `STEP` (command, exit status, expectation) or `CHECK` (expected and actual
value) of the harness. All passed.

| § | Drilled | Observed |
|---|---|---|
| 1 | CA gauges and warnings on a short-lived CA. The cliff | Startup line `Warning: node CA <12 hex> expires in 0 days`. `can_issue` was 1, then 0 when `remaining_seconds` reached 3600 (3599.69 at the first 0). Enrollment then failed. On the node it printed only `node agent failed: control-plane request failed`. A restart past the cliff still served, with `… cannot cover a node certificate …`. `openssl x509 -enddate` worked |
| 2.2 | Cancel an unredeemed ticket | `enrollment-ticket-cancel --reason withdrawn` returned the cancellation. The ticket then could not enroll |
| 2.3 | B0, bundle 0 | `generate-wrapping-key`, `export-keys`, manual `backup` (0.15 s, PostgreSQL 16 client tools) and `verify-key-bundle` passed. The manifest's `keys.node_ca_cert_sha256` is the old CA's DER hash. The scheduled backup service was **not** drilled (no systemd) |
| 2.4 | `vmctl node-ca-init` | Directory 0700, `ca.pem` and `ca-key.pem` 0600. It refuses an existing directory. `sha256sum` gives the PEM-file hash and `openssl x509 -outform DER \| sha256sum` the DER hash, as the runbook says. The CA is valid one year |
| 2.5 | `CONFIG.ops36` | As written |
| 3.1, 3.3 | Drain, cordon, plan | **Difference (run 1), runbook corrected.** A node without a capacity specification already reports `"maintenance_mode":"cordoned"`. Every `node-maintenance-set` answers `API request rejected: conflict` (`internal/machines/node_maintenance_mode.go:90-93`). The plan for an empty node: `machines: []`, `runtime_drained: true`, `retained_disks: 0` |
| 3.4 | Revoke | A wrong `--confirm` is refused. After `node-revoke`, the running agent printed `node revoked by control plane; stopping`, exited 77 within 27 s and wrote `revoked.json` |
| 4.1–4.2 | The switch | The control plane restarted on the new CA with the old CA verify-only. `authority_key_info` carries the new PEM prefix, `remaining_seconds` is 3.15e7 and `can_issue` is 1. No `Warning: node CA` line |
| 4.3 | The window | The §4 query listed the two still-enrolled old-CA nodes before and after the switch. Both kept heartbeating after the switch. A forced rotation printed `node agent failed: issuer pin mismatch`, and the old certificate went to `overlap` with `overlap_until` = rotation + 5 min. A heartbeat inside the overlap was accepted. A revocation sent inside the overlap reached the node (`node revoked by control plane`, `revoked.json`). The second node's heartbeat at rotation + 5.5 min failed with only `control-plane request failed`. A revocation sent **after** its overlap still reached it, because the old CA was still verify-only. **New, runbook corrected:** the refused rotation leaves a new-CA certificate `active` in the database until its own expiry, so the §4 query, `status` and `by_issuer` can show a dead node as moved |
| 4 | Refused configurations | A verify-only CA at the active CA's path, and two entries: both `control plane failed: invalid configuration` (the runbook named only the certificate-level message; corrected). A switch with no verify-only CA started, and an old-CA node failed at its next request (the §9 variant). `CONFIG.pre-ops36` started again and loaded the old CA |
| 4.4 | B1, bundle 1 | `export-keys`, `backup` and `verify-key-bundle` passed. Bundle 0 is refused against B1. B1's manifest names the new CA |
| 5.1 | Kept state | A kept `identity.json` with the new CA file: `node state trust mismatch`. A kept `revoked.json` alone: `revocation marker names node <old id>, not the installed identity; …`. Both now in the runbook |
| 5.2–5.4 | Re-enrollment | A new ticket, a node configuration with the new `ca.pem` and a fresh state directory: enrolled. `identity.json` `node_ca_sha256` (only that field read) = `sha256sum` of the new `ca.pem`. `issuer_sha256` = the new DER hash. A rotation under the new CA succeeded, the node heartbeats, and the inventory lists the old ID as `Revoked` |
| 5.3 negative | Old CA after the switch | `node agent failed: node issuer pin mismatch` after redemption. The reserved node stays in the inventory, not revoked, with one certificate. A retry fails the same way. Revocation is required (runbook expanded) |
| 6 | After the last host | The §4 query is empty. B2 and `verify-key-bundle` passed. `retire` while loaded: `API request rejected: ca_still_loaded`. After a restart without `node_ca_verify_cert_files`, `retire` succeeded (generation 0→1) and repeated safely. Afterwards both `CONFIG.pre-ops36` and `CONFIG.ops36` are refused at startup, with the retired-CA messages for the active and the verify-only slot |
| 7 | Fenced restore of B2, then a replacement on the target | The restore wrote receipt v2 (`mode: fenced`). The target served. A new CA with the receipt's CA verify-only served. Dropping the receipt's CA, and listing the source's CA as verify-only beside the receipt's CA (run 3; run 2 dropped the receipt's CA in that case too, see the mutation check), both refused with `restored installation keys are missing, do not match the restored metadata, or are the source installation's keys` |
| 8 | Rollback | Before any new-CA node: `CONFIG.pre-ops36` served the old CA. **After a new-CA node enrolled (difference from the runbook, corrected):** that node failed at its first request after the rollback, not at its next rotation, because the rollback configuration does not trust the new CA. Going forward again brought it back unchanged |

## Differences found and corrected in the runbook

1. §8, rollback after the switch: nodes enrolled under the new CA fail at once, not at their
   next rotation.
2. §3.1 and §3.3: `--from` must be the plan's current mode. A node without a capacity
   specification reports `cordoned`, and every transition answers `conflict`. Skip the
   transitions for such a node.
3. §4 step 1: field-level refusals print only `control plane failed: invalid configuration`.
4. §4 step 3 and §6 step 1: a node that refused its rotation keeps a new-CA `active` row for up
   to an hour. Check heartbeats, not only issuer counts.
5. §4 step 3: what the node's journal shows at each end of the window (only `issuer pin
   mismatch`, then a generic request failure), and that a revocation still reaches a dropped-off
   node while the old CA is verify-only.
6. §5.1 and §5.3: the exact refusals for kept state, and what a wrong-CA enrollment leaves
   behind.
7. §1: the observed cliff, and the opaque node-side message after it.

## Mutation check of the drill

`scripts/lab/ops36_node_ca_drill_mutants.sh` breaks one product behaviour per mutant in a copy
of the source. It runs the whole drill against a fresh database and requires a difference at the
step that checks that behaviour. Lab runs `ops36-mut-a` to `ops36-mut-e` used 9 mutants. No
counted result is a build failure. The first M6 and M9 attempts did not build, because of a
runner quoting bug (bash 5.2 `patsub_replacement`); they were fixed and re-run, and the
failures are not counted.

| Mutant | Change | Result |
|---|---|---|
| M1 | Overlap 5 → 15 minutes (`internal/enrollment/rotation.go`) | Killed: the node no longer drops off at rotation + 5.5 min |
| M2 | Verify-only CAs left out of the TLS pool (`internal/nodepki/trust.go`) | Killed: old-CA nodes fail right after the switch (7 differences) |
| M3 | `CanCover` without the one-hour margin (`internal/nodepki/pki.go`) | Killed: `can_issue` stays 1 and enrollment works past the cliff |
| M4 | Rotation `ca_pem` pin check removed (`internal/nodeclient/rotation.go`) | Detected by the refusal-text check only. The rotation is still refused, by the next check (the issued certificate must chain to the pinned CA, `untrusted issued certificate`), so the outcome does not change |
| M5 | Enrollment `ca_pem` pin check removed (`internal/nodeclient/client.go`) | Detected by the refusal-text check only, for the same reason (`issued certificate is not trusted`) |
| M6 | Retired verify-only CA accepted at startup (`cmd/control-plane/node_ca_rotation.go`) | Killed |
| M7 | Revocation exit status 77 → 1 (`internal/nodeclient/revocation.go`) | Killed |
| M8 | No CA-expiry startup warning (`cmd/control-plane/authority.go`) | Killed |
| M9 | Source-CA key check skipped after a fenced restore (`internal/cprecovery/receipt_ca_set.go`) | **Survived** the run 2 form of the §7 case, which also dropped the receipt's CA, so startup refused for that other reason. The case was fixed to keep the receipt's CA loaded (run 3, 0 differences). Then it was killed (`ops36-mut-e`) |

Result: 7 killed at their target step, 2 detected only by their refusal text (the product's
second check gives the same outcome), 0 undetected.

The review of #907 re-ran M2, M4, M6 and M9 at `04133a82` (`rv907-mut-a`, `rv907-mut-b`): M2
killed (7 differences), M6 and M9 killed, M4 detected only by its refusal text, as above.

## What remains for the lab window

The host half of the procedure, which needs real nodes:

- installed control plane with its unit and the scheduled backup;
- Ready nodes with a capacity specification, so drain and cordon actually move;
- every machine step of §3.2 and §5.5: evacuation, publication, restore, tombstone reassignment,
  and holds that stay zero;
- §5.1's unit, forwarding and archive steps;
- §5.3's `service-plan` and `service-apply`;
- §5.4's qualification, and a rotation by the running agent one hour later;
- the helper workspace and the old identity's records;
- the window measured with the agent's own rotation;
- the duration per node and for the whole window.

The procedure stays non-rolling. Capacity reaches zero at the switch until K2b `cutover` and K3
(the node trust set) are built. Those need the human decisions of
[design](../design/authority-key-rotation.md) §8 (Q1 custody, Q3 lifetimes and thresholds, Q4 CA
delivery, Q7 laggards) and INS-01 U3a.
