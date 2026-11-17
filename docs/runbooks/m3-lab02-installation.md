# Lab02 M3 persistent installation procedure (proposed, needs review)

Status: **proposed tooling, not executed.** This turns step 2 of the
[milestone execution order](milestone-execution-order.md) into exact commands for
lab02 only. It adds one lab tool, `scripts/lab/m3_lab02_install.py`, for the
setup steps that had no committed tooling: the scoped forwarding account, the
control-plane (CP) state and the node service-install inputs. Everything else is
an existing product command. Nothing here has run on lab02. Review the tool and
this sequence before any of it is executed.

Inputs already in place (recorded in the separate step 2 evidence report,
`docs/reports/m3-lab02-step2-2026-11-17.md`):

- Desktop candidate `/var/lib/agents-cloud/desktop-images/candidate-bXdzgpYY`,
  built by the corrected builder with the pinned agent `57bd6854…`.
- Signed release `v0.0.0-lab+m3.f0544afa`, verified and extracted on lab02 at
  `/opt/agents-cloud-lab/release-m3-f0544afa-20261117/extracted`.

## Tool boundaries

The tool runs as root on lab02 through the UUID-pinned QGA path. It checks the
hostname, SMBIOS UUID and the absence of `/var/run/reboot-required` first. Each
subcommand refuses existing paths and accounts instead of adopting them, creates
files with `O_EXCL`, never prints secrets and writes a root `0400` receipt under
`/var/lib/agents-cloud-m3/`. On a refusal it exits 2 and leaves what it created
in place for review; it does not roll back. The single exception is the sshd
fragment it just wrote, which it removes when the effective-configuration check
fails. It never runs the node installer, issues tickets, creates product users
or starts workloads.

| Subcommand | Creates | Checks |
| --- | --- | --- |
| `preflight` | nothing | paths, accounts, port 18443, `/run` GID 61002 entries, PostgreSQL and ssh state, disk budget |
| `route-account --public-key-file F` | system account `ac-m3-forward` (locked password, `nologin`), root-owned `/var/lib/agents-cloud-m3-forward/.ssh/authorized_keys` with `restrict,port-forwarding,permitopen="127.0.0.1:18443",command="/usr/bin/false"`, `/etc/ssh/sshd_config.d/40-agents-cloud-m3-forward.conf`; creates `/run/sshd` only if absent | `sshd -t`; `sshd -T` for root is unchanged by the fragment; `sshd -T` for the account shows local-only forwarding to `127.0.0.1:18443`, no listen, TTY, agent, X11, tunnel or user rc, `ForceCommand /usr/bin/false`, publickey only. Reloads ssh only if it is already active |
| `cp-prepare --release-dir D --control-plane-sha256 … --vmctl-sha256 … --unit-sha256 … --sysusers-sha256 …` | `agents-cloud-cp` through the shipped sysusers file; `/opt/agents-cloud/bin/{control-plane,vmctl}`; fresh random PostgreSQL role and database (SCRAM verifier computed locally, so the password never reaches the server); server CA (key root-only in `/var/lib/agents-cloud-m3-ca`) and a 90-day `127.0.0.1` serverAuth leaf; node issuer (`vmctl node-ca-init`) and execution key (`vmctl execution-key-init`) as the CP account; `/etc/agents-cloud/control-plane.json`; the shipped unit | release bytes match the signed-manifest pins; the leaf verifies against the CA and carries the IP SAN and serverAuth; `systemd-analyze verify`. Does not start anything |
| `cp-start [--ttl 15m]` | bootstrap token at `/etc/agents-cloud/private/bootstrap.token` (`vmctl bootstrap`, which applies migrations), then `systemctl enable --now` | `/healthz` over TLS with the new CA; a single listener on `127.0.0.1:18443` |
| `node-prepare --reserved-node-id ID --ticket-file F --candidate C --release-dir D --node-agent-sha256 … [--enable-service]` | `agents-cloud` 61002:61002 (`/nonexistent`, `nologin`, no supplementary groups); `/opt/agents-cloud-input/node-agent`; `/var/lib/agents-cloud/m3-desktop-runtime` (Firecracker/jailer copies, empty `0700` workspace); `/etc/agents-cloud-input/{node,preflight,services,runtime-trust,smoke-profile}.json`, CA copies and the ticket | candidate guest agent, root/data hashes and manifest; Firecracker, jailer and kernel pins; release node-agent pin; fleet plus qualification disk budget; no existing forwarding unit |

The node inputs match the reviewed desktop lab contract
(`desktop_fixture.runtime_contract`, `lab_node_memory_policy` with a 6 GiB
runtime budget, managed forwarding) and the overlay in
[persistent workflow preparation](m3-persistent-workflow-preparation.md): all
reconciliation modes, the three relays and automatic qualification. The trust
document's public key is re-derived from the CP execution key with
`vmctl execution-key-public`, not passed in.

## Proposed sequence

1. Parent snapshot (`parent-observe.py`) and `m3_lab02_install.py preflight`.
2. On the Mac, create a new task-only Ed25519 key in a `0700` operator
   directory. Upload only the public key. Run `route-account`. Pin the printed
   host key in a task-only `known_hosts`. Start the foreground tunnel from
   [loopback origin](m3-loopback-origin.md#guest-forwarding-prerequisite-after-network-cleanup-only)
   under an owned supervisor. Test that `127.0.0.1:18443` is forwarded, and that
   another destination (for example `127.0.0.1:5432`), a remote forward and a
   shell are refused.
3. `cp-prepare` with the pins from the signed manifest, then `cp-start`. Copy
   the public `server-ca.pem` to the Mac. Copy the bootstrap token through QGA
   into a `0600` operator file. Redeem it once through the setup form or its
   `/v1/bootstrap` call over the tunnel, creating the administrator and the
   target project. Log in with `vmctl user login --password-stdin`.
4. Create the users and projects through the
   [project/member flow](project-membership.md): owner, `operator` and `viewer`
   on the target project; the foreign user and its owner on a second project.
   Generate passwords locally into `0600` files.
5. Issue `vmctl user enrollment-ticket --pool lab --ttl-seconds 600`. Upload the
   ticket to a root `0600` file. Run `node-prepare --enable-service`, then
   `vmctl node service-plan`. Review the plan, then run `vmctl node service-apply`.
   If preflight reports `NeedsReboot`, stop.
6. Register the artifact policy, node capacity, project quota and template with
   the observed pins. Confirm qualification and Ready through the normal APIs.

Step 3 of the execution order (the ordinary-user workflow and the persistent M1
checks) follows only after step 6 is confirmed.
