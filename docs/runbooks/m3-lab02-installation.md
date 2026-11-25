# Lab02 M3 persistent installation procedure

Status: **executed on lab02 on 18 November 2026 and reached Ready**
([run report](../reports/m3-lab02-install-2026-11-18.md)). The installation is
left running for step 3. Step 4 teardown uses the
[checklist](#teardown-checklist-step-4) below. This turns step 2 of the
[milestone execution order](milestone-execution-order.md) into exact commands for
lab02 only. It adds one lab tool, `scripts/lab/m3_lab02_install.py`, for the
setup steps that had no committed tooling: the scoped forwarding account, the
control-plane (CP) state and the node service-install inputs. Everything else is
an existing product command. Run only the tool revision pinned in
[Tool pins](#tool-pins).

## Pinned inputs

The tool hard-codes every input. A different input needs a reviewed change to
the tool. These inputs are the fresh cycle's (phase C of
[the fresh-cycle runbook](m3-lab02-fresh-cycle.md)), from
[the release report](../reports/m3-lab02-fresh-release-2026-11-19.md). The
18 November installation used release `f0544afa` and candidate
`candidate-bXdzgpYY` from the
[step 2 evidence report](../reports/m3-lab02-step2-2026-11-17.md); its frozen
copies are under `internal/m3teardown/testdata/install-20261118/`.

| Input | Pin |
| --- | --- |
| Signed lab release `v0.0.0-lab+m3.85718976` (source `857189761865eae23ecc9a50c13922cac2c59feb`, lab test key `550783d8…`) | archive `dd4c5b2a6d730e7dca15eabc1a919cd69e9ef8a434e422b6828175bc7bc16a13`, manifest `a1a07484…`, extracted at `/opt/agents-cloud-lab/release-m3-85718976-20261119/extracted` |
| Release files (signed-manifest values) | `bin/control-plane` `9b0be3d4…`, `bin/vmctl` `788aacdb…`, `bin/node-agent` `5081e3da…`, CP unit `6178afe7…`, CP sysusers `648519ac…` |
| Desktop candidate `candidate-tdhzf2wX` (unqualified) | root `8ea4af04ca278fb6bd661e12480bc222d7fed336193980247e46a4bc58357b9e`, data `543a7a2d4a43a49f40257e9f8c425b07447d27be1f0e7222777dfddb7e69f828`, manifest `684d2eaf…`, `SHA256SUMS` `38051623…`; the tool also checks every `SHA256SUMS` row |
| Guest agent (the release's `bin/guest-agent`) | `656c6a33e6c4f8d32b8c7ae075bf440659d4850066487c5fc7839f459fe7f356` |
| Node `relay_project_percent` | `50`, written explicitly in `node.json` (H5) |
| Firecracker/jailer v1.16.0, kernel 6.1.155 | as in the tool (unchanged lab pins) |

## Coordinator decisions (review of PR #378)

1. **No boot enablement for node services.** `enable_service` is fixed to
   `false`, and the tool has no `--enable-service` option. `service-apply` still
   starts the helper and the agent. The M1 restart checks use explicit restarts.
2. **Server certificate lifetime.** A 90-day lab server CA and a 90-day leaf are
   accepted.
3. **Bootstrap redemption.** The bootstrap token may be redeemed through the
   same `/v1/bootstrap` call that the setup form makes, over the tunnel.
4. **sshd fragment.** A `Match User` fragment in `/etc/ssh/sshd_config.d` is
   accepted. The tool refuses, and removes the fragment it wrote, if any other
   account's effective settings change. The step-4 teardown removes the fragment
   (see [Teardown checklist](#teardown-checklist-step-4)).
5. **Node relay share (fresh cycle, H5).** `relay_project_percent` is `50`, the
   product default, written explicitly in `node.json` so the `node-prepare`
   receipt records it: as `relay_project_percent` (read back from the written
   file) and in the `node.json` input hash
   ([fresh-cycle D.0](m3-lab02-fresh-cycle.md#d0-node-configuration-relay_project_percent)).
   The tool refuses any value that is not an integer from 1 to 100 (the node
   client's range; `0` would silently mean the default) before a host change.
   A stream closed with `4429 capacity` during the step-3 rerun is a share
   finding: record it and stop; do not switch to `100` inside the run.

## Tool boundaries

The tool runs as root on lab02 through the UUID-pinned QGA path. It first checks
the hostname, the SMBIOS UUID and that `/var/run/reboot-required` is absent.

- **No adoption.** Each subcommand refuses existing paths and accounts instead
  of adopting them. It creates files with `O_EXCL|O_NOFOLLOW`.
- **No secrets in output.** It never prints secrets and writes no secret values
  into its journal or receipts.
- **Intent journal.** Before each host change, it appends an intent line to the
  root `0600` file `/var/lib/agents-cloud-m3/journal.jsonl`. When a subcommand
  completes, it writes a root `0400` receipt next to the journal. An entry that
  has no matching receipt marks a change that may be partial.
- **Exit codes.** Exit 0 is success. Exit 2 is a refusal. Exit 3 is an
  unexpected error: the tool prints no traceback, and the run is uncertain, so
  read the journal.
- **No rollback.** On exit 2 or 3, everything the run created stays in place
  for review. There is one exception: the sshd fragment it just wrote, which it
  removes, and the journal records that removal.
- **No retry.** A rerun refuses because of the paths left behind. Inspect the
  journal and resolve the state through review. Do not delete paths to force a
  rerun.
- **Out of scope.** The tool never runs the node installer, issues tickets,
  creates product users or starts workloads.

| Subcommand | Creates | Checks |
| --- | --- | --- |
| `preflight` | nothing (no journal) | paths, accounts, port 18443, `/run` GID 61002 entries, PostgreSQL and ssh state, disk budget, existing state directory |
| `route-account --public-key-file F` | `ac-m3-forward` system account and group (locked password, `nologin`); root-owned `/var/lib/agents-cloud-m3-forward/.ssh/authorized_keys` with `restrict,port-forwarding,permitopen="127.0.0.1:18443",command="/usr/bin/false"`; `/etc/ssh/sshd_config.d/40-agents-cloud-m3-forward.conf`; `/run/sshd` only if absent | `sshd -t`. `sshd -T` for **every other account** in `/etc/passwd`, from `127.0.0.1` and `192.168.122.1`, is identical before and after. `sshd -T` for the account shows local-only forwarding to `127.0.0.1:18443`, no listen, TTY, agent, X11, tunnel, stream-local or user rc, `ForceCommand /usr/bin/false`, and publickey only. It reloads ssh only if `ssh.service` is already active |
| `cp-prepare` | `agents-cloud-cp` (shipped sysusers file); `/opt/agents-cloud/bin/{control-plane,vmctl}`; a fresh random PostgreSQL role and database (the SCRAM verifier is computed locally, so the password never reaches the server); a server CA (key root-only in `/var/lib/agents-cloud-m3-ca`) and a 90-day `127.0.0.1` serverAuth leaf; the node issuer (`vmctl node-ca-init`) and execution key (`vmctl execution-key-init`), both created as the CP account; `/etc/agents-cloud/control-plane.json`; the shipped unit | release bytes match the pins; the leaf verifies against the CA and has the IP SAN and serverAuth; `systemd-analyze verify`. Starts nothing. The receipt records the role and database names |
| `cp-start [--ttl 15m]` | bootstrap token at `/etc/agents-cloud/private/bootstrap.token` (`vmctl bootstrap`, which applies migrations), then `systemctl enable --now` for the CP unit (the unit carries the three relay flags) | `/healthz` over TLS with the new CA; a single listener on `127.0.0.1:18443` |
| `node-prepare --reserved-node-id ID --ticket-file F` | `agents-cloud` 61002:61002 (`/nonexistent`, `nologin`, no supplementary groups); `/opt/agents-cloud-input/node-agent`; `/var/lib/agents-cloud/m3-desktop-runtime` (Firecracker/jailer copies and an empty `0700` workspace); `/etc/agents-cloud-input/{node,preflight,services,runtime-trust,smoke-profile}.json`, CA copies and the ticket. It **removes the uploaded ticket `F`** after a verified copy, so one protected copy remains | candidate pins and every checksum row; Firecracker, jailer and kernel pins; release node-agent pin; fleet plus qualification disk budget; no existing forwarding unit; ticket is a root `0600` regular file |

The node inputs match the reviewed desktop lab contract
(`desktop_fixture.runtime_contract`, `lab_node_memory_policy` with a 6 GiB
runtime budget, managed forwarding) and the overlay in
[persistent workflow preparation](m3-persistent-workflow-preparation.md): all
reconciliation modes, the three relays and automatic qualification. The trust
document's public key is re-derived from the CP execution key with
`vmctl execution-key-public`, not passed in.

## Sequence

1. Parent snapshot (`parent-observe.py`), then `m3_lab02_install.py preflight`.
   Verify the tool's hash against [Tool pins](#tool-pins) after upload.
2. On the Mac, create a new task-only Ed25519 key in a `0700` operator
   directory. Upload only the public key, then run `route-account`. Compare the
   printed host key with the discovery fingerprint
   `SHA256:YQ9qCagjb5uzCx5PDgekpGD+9oTsTR9D2jPYLJDSqF4` and pin it in a
   task-only `known_hosts`. Start the foreground tunnel from
   [loopback origin](m3-loopback-origin.md#guest-forwarding-prerequisite-after-network-cleanup-only)
   under an owned supervisor. Test that `127.0.0.1:18443` is forwarded. Test
   that these are refused: another destination (`127.0.0.1:5432`,
   `localhost:18443`), a remote forward, a shell command and a PTY.
3. Run `cp-prepare`, then `cp-start`. Copy the public `server-ca.pem` to the Mac.
   Copy the bootstrap token through QGA into a `0600` operator file. Redeem it
   once over the tunnel, through the setup form or the same `/v1/bootstrap`
   call, to create the administrator and the target project. Log in with
   `vmctl user login --password-stdin`. If the token expires first, use only the
   documented `vmctl bootstrap --renew-expired` with the same token file, as the
   CP account.
4. Create the users and projects through the
   [project/member flow](project-membership.md):
   - `owner`, `operator` and `viewer` on the target project;
   - the foreign user and its owner on a second project.

   Generate passwords locally into `0600` files.
5. Issue the ticket into a new `0600` file in the operator directory, with the
   administrator connection flags (`--origin`, `--ca-file`, `--state-dir`):
   `vmctl user enrollment-ticket --pool lab --request <NAME> --ttl-seconds 600 --output <OPERATOR-DIR>/node.ticket`.
   `--request` and `--output` are required; without them the command refuses and
   writes no ticket. Keep `reserved_node_id` from standard output. Upload the
   ticket to a new root `0600` file and run `node-prepare` (no boot enablement).
   Then run `vmctl node service-plan --config /etc/agents-cloud-input/services.json --output /etc/agents-cloud-input/service-plan.json`.
   Review the plan and confirm `enable_service: false`, then run
   `vmctl node service-apply --plan /etc/agents-cloud-input/service-plan.json`.
   If preflight reports `NeedsReboot`, stop.
6. Register the artifact policy, node capacity, project quota and template with
   the observed pins. Confirm qualification and Ready through the normal APIs.

Step 3 of the execution order (the ordinary-user workflow and the persistent M1
checks) follows only after step 6 is confirmed.

## Host changes made by this tool

Before teardown, read the journal and receipts under `/var/lib/agents-cloud-m3`.
Together they record every change below. Changes made by the product commands
(`service-apply`, bootstrap/API rows) are listed separately in the checklist.

| Subcommand | Host change |
| --- | --- |
| any | `/var/lib/agents-cloud-m3/` (root `0700`): `journal.jsonl` and the receipts |
| `route-account` | account and group `ac-m3-forward` (written to `/etc/passwd`, `/etc/group` and `/etc/shadow`); `/var/lib/agents-cloud-m3-forward/` and its `.ssh/authorized_keys`; `/etc/ssh/sshd_config.d/40-agents-cloud-m3-forward.conf`; an ssh reload if active; `/run/sshd` if it was absent (tmpfs, adopted by `ssh.service`) |
| `cp-prepare` | account and group `agents-cloud-cp` (allocated system ID); `/opt/agents-cloud/`; `/etc/agents-cloud/` (config, public CA copies, `private/` with the database URL, TLS leaf and key, node issuer and execution key); `/var/lib/agents-cloud-m3-ca/` (server CA private key); PostgreSQL role and database `ac_m3_*` (names in the receipt and journal); `/etc/systemd/system/agents-cloud-control-plane.service` |
| `cp-start` | `/etc/agents-cloud/private/bootstrap.token`; schema and bootstrap rows in the new database; `systemctl daemon-reload`; the `multi-user.target.wants` link; the running CP service |
| `node-prepare` | account and group `agents-cloud` 61002; `/opt/agents-cloud-input/`; `/etc/agents-cloud-input/` (with the ticket); `/var/lib/agents-cloud/m3-desktop-runtime/`; removal of the uploaded ticket file |

## Teardown checklist (step 4)

The reviewed, one-run tool for this checklist is `cmd/lab-m3-teardown`. Its
allowlist is tested to equal the host changes below, and its exact commands,
preconditions and post-checks are in [the teardown runbook](m3-lab02-teardown.md).

Step 4 performs typed workload and installation teardown first, following the
existing installation-teardown procedure: workloads, holds, the node services,
units, `/etc/agents-cloud-services`, `/opt/agents-cloud-services`, `DATA/service-*`,
`/var/lib/agents-cloud-node` and the forwarding state. Only then remove the
state this tool created, in this order, after checking each path against the
journal:

1. **Route.** Close the owned Mac tunnel, then prove there are no active
   `ac-m3-forward` sessions. Remove
   `/etc/ssh/sshd_config.d/40-agents-cloud-m3-forward.conf`, then run `sshd -t`.
   Confirm that `sshd -T` for the other accounts matches the pre-change state,
   and reload ssh only if it is active. Remove
   `/var/lib/agents-cloud-m3-forward` and the account and group. On the Mac,
   remove the task key and `known_hosts`.
2. **Node inputs.** Remove `/etc/agents-cloud-input` (including the ticket and
   the plan), `/opt/agents-cloud-input`, `/var/lib/agents-cloud/m3-desktop-runtime`
   (only after the runtime teardown leaves it empty of workloads) and account
   61002.
3. **CP.** Run `systemctl disable --now agents-cloud-control-plane.service`.
   Remove the unit, then run `daemon-reload`. Drop the `ac_m3_*` database and
   role. Remove `/etc/agents-cloud`, `/opt/agents-cloud`,
   `/var/lib/agents-cloud-m3-ca` and the `agents-cloud-cp` account and group.
4. **Evidence.** Preserve a sanitized copy of the journal and receipts, then
   remove `/var/lib/agents-cloud-m3` and the tool directory
   `/opt/agents-cloud-lab/m3-install-<TOOL8>-<DAY>` (`TOOL8` = the first 8 hex
   of the pinned tool below; the 18 November one was `m3-install-6754ca3c-20261118`), which holds the tool and
   the uploaded public key. On 18 November the key stayed `0666` as uploaded;
   from 19 November `install-seal.sh` seals the tool and the key root `0400`
   before the first tool run (fresh-install report, step 0b). Verify that every path, account, unit,
   listener (18443) and the database are absent. Take a bounded parent
   comparison. Leave `/run/sshd` to `ssh.service`.

## Validation of this revision

- `python3.12 -m unittest test_m3_lab02_install` (from `scripts/lab`) passes.
  The tool needs Python 3.11 or later (`hashlib.file_digest`). It runs only on
  lab02 under its `python3` (3.12); the Mac's `/usr/bin/python3` 3.9 is not a
  supported interpreter for the tool or its tests.
  The tests cover the refusal paths of every subcommand before any host change,
  fragment removal, journal ordering, secret-free output and the pins.
- A disposable Ubuntu 24.04 container ran `route-account` against real OpenSSH
  `1:9.6p1-3ubuntu13.20` (the lab02 version) and passed these checks:
  - the account was created with a locked password;
  - 46 accounts × 2 peer addresses were unchanged;
  - `-L` to `127.0.0.1:18443` worked;
  - these were denied: `127.0.0.1:5432`, `localhost:18443`, Unix-socket
    forwarding, `-R`, a shell command, a PTY and sftp;
  - a fragment carrying a global setting was refused and removed.

  The same container generated the server CA and leaf with OpenSSL 3.0.13. They
  passed `openssl verify -x509_strict -purpose sslserver` and a Python TLS check
  against the IP SAN. This is not lab02 evidence.

## Tool pins

Fresh-cycle revision (P-7, bound to release `85718976` and candidate
`candidate-tdhzf2wX`): merged through PR #466 (head `3175847f`, after its
independent review; merge `990e7a1e`). Upload only these bytes and check the hash
on lab02 before `preflight`:

| File | SHA-256 |
| --- | --- |
| `scripts/lab/m3_lab02_install.py` | `f18bcf15d4b5e99285828905e0e8aeb5ee35e16f96de31422f8275d7bf0188ee` |
| `scripts/lab/test_m3_lab02_install.py` | `13386d66164db140dd30b2ce2953c3ae6a9a9b65666349a505bc96c079ef2589` |

The 18 November revision (PR #378, head `38679a59`, merge `15edc036`: tool
`6754ca3cc0ed28b6c84eaf74c20def98e391bc01fa99bf77a64e3a9ec8ed00a4`, tests
`3b5c99ea7b6bc35d6b022801133e44d81419a0d63e81a668f43a00f54e600966`) is the
torn-down installation's provenance; do not upload it again.
