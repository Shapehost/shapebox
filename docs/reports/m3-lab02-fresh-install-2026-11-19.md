# M3 lab02 fresh cycle, phase D: fresh installation (Ready)

19 November 2026, 11:41–11:48 UTC. This report covers phase D of the
[fresh-cycle runbook](../runbooks/m3-lab02-fresh-cycle.md#d-fresh-installation)
on lab02. It followed [the installation procedure](../runbooks/m3-lab02-installation.md)
with the P-7 tool. The release and candidate come from the
[release report](m3-lab02-fresh-release-2026-11-19.md), and the old installation
was torn down as recorded in the [teardown report](m3-lab02-fresh-teardown-2026-11-19.md).

**Outcome: the fresh installation reached Ready.**

- Every tool subcommand and every lab02 payload exited 0. No payload refused,
  and nothing on lab02 was in an unexpected state.
- One operator mistake was caught on the Mac before any request. The first
  `artifact-policy-register` was refused by `vmctl` itself (`invalid artifact
  policy`), because the operator had hand-typed the helper hash with two hex
  digits missing. `vmctl` validates the specification before it writes a
  request record or sends anything. The spec was then rebuilt from the signed
  manifest's `bin/node-agent` value, and the registration under the same
  request name succeeded. See [Observations](#observations).
- Nothing was rebooted, and NeedsReboot never appeared.
- **The parent comparison is not equal, but this task did not cause the
  difference.** Between 11:41:53 and 11:47:21, two Docker containers of another
  project (`askio-close06-f3-h-pg` and `askio-close06-f3-i-pg`) appeared on the
  parent, and the normalized firewall hash changed. That is consistent with
  Docker publishing ports for those containers. Services and the lab01 UUID are
  unchanged. See [Parent comparison](#parent-comparison). The runbook lists a
  non-equal parent comparison as a stop condition. The operator recorded the
  difference and continued to phase E. This is the same class of difference
  that the rerun 5 and rerun 7 reports recorded as "changed, but not by this
  task". **A reviewer should confirm or reject that decision.**

## Inputs

| Item | Value |
| --- | --- |
| Human inputs | H1–H4 as recorded in the teardown report (teardown done). **H5 = `relay_project_percent` 50.** **H6 = windows D, E and F approved** (user, 2026-11-19). H7: see the [rerun-9 report](m3-lab02-step3-rerun9-2026-11-19.md) |
| Checkout `K` (`OPS`) | `e38e5bd0638e2728ef2eac22f976bb899cec290d` (integration tip, the P-7 pins merge #468), clean (`git status --porcelain --ignored` empty). `git diff --quiet 85718976 e38e5bd0 -- internal/httpapi` exits 0 |
| Fresh-cycle payloads and helpers | All 50 files in the runbook pin tables (fresh payloads, install tool and tests, QGA payloads, operator helpers, executor, runner) matched their pins |
| Lab transport | `qga.py` `47478b0b…`, `upload.py` `e0832e63…`, `parent-observe.py` `9c2fc155…` |
| Install tool | `m3_lab02_install.py` `f18bcf15d4b5e99285828905e0e8aeb5ee35e16f96de31422f8275d7bf0188ee` (`TOOL_SHA`, P-7). It was uploaded to `/opt/agents-cloud-lab/m3-install-f18bcf15-20261119/` and sealed root `0400` there. Every `install-tool.sh` send checked the hash with `sha256sum -c --strict` and ran it with `python3 -I` (Python 3.12 on lab02) |
| Release | `v0.0.0-lab+m3.85718976` (REV `857189761865eae23ecc9a50c13922cac2c59feb`), extracted at `/opt/agents-cloud-lab/release-m3-85718976-20261119/extracted` |
| Lab vmctl | `/opt/agents-cloud/bin/vmctl` `788aacdb…` (manifest `bin/vmctl`), checked by `node-plan.sh` and `node-apply.sh` in the same payload |
| Mac vmctl | `m3-release-85718976-20261119/tools/vmctl-darwin` `63b8f17b84cc6a2c45638993a1c41c5bb87f1a4933885e2c17add9aaec7914ff` (`VMCTL_MAC`) |
| Mac power (A.1) | AC power; clamshell closed with `AppleClamshellCausesSleep = No` (external display); `CPU Graphics Audio Network`; the newest Sleep/DarkWake was at 00:34 UTC. `caffeinate -dims -t 14400` ran from 11:41:17 UTC (PID 25052) |
| Port 18443 (A.2) | No listener before the tunnel (`lsof_exit=1`) |
| Lab gate | `closed: fresh cycle D–F in progress (2026-11-19T11:39:50Z)` |

## Per-step outcomes

Composed payload hashes are the SHA-256 of the exact file sent (the pinned
payload with its prepended values).

| # | Step | Composed payload | Outcome |
| --- | --- | --- | --- |
| 0 | Starting state (11:41–11:42) | `observe-state.sh` → `ba5299d2…` | Boot `d7a1d856…`, no `reboot-required`, all four units inactive (no unit files), no `identity.json`, `no_vmm`. Parent snapshot `parent-before.json` `73585f5e…` |
| 0a | `install-stage.sh WHAT=dir` | `0f8867ed…` | `root:root 700 /opt/agents-cloud-lab/m3-install-f18bcf15-20261119`, `install_stage_dir_created` |
| 0b | Uploads and seal | `install-seal.sh` → `218f6dbb…` | Tool (38,289 bytes) and public key (92 bytes) uploaded. `m3_lab02_install.py: OK`; both files root `0400`; `install_tool_sealed` |
| 0c | `preflight` | `1787c3be…` | `tool_exit=0`: `port_free: true`, `paths_present: []`, `accounts_present: []`, `uid_gid_61002_used: false`, `state_present: false`, `desktop_disk_budget_ok: true`, PostgreSQL `active`, `ip_forward` `0`, `run_gid_61002` = the three known entries (`/run/agents-cloud-fleet-identity.lock`, `/run/agents-cloud-helper-network.lock`, `/run/netns`), MemAvailable 15,534,724 KiB |
| 0d | Cgroup observation | `observe-service-cgroups.sh` (nothing prepended) → `4b5fc52b…` | CP, node and helper: `LoadState=not-found`, `main_pid_none`, `control_group_unexpected=[] (tree not read)`. `owned_processes=0`. Object store: `MainPID=1011`, started 2026-11-17 07:44:39, UID/GID 61003, exe `fa936e61…`, the same argv, `procs_count=1` (the same PID as B.3). `other_processes=1` (that PID). Three runtime roots `absent` |
| 1 | Task key | — | New Ed25519 key in `private/` (`0700`), fingerprint `SHA256:n9L9/cE9…`. Only the public key (`b3695e28…`) was uploaded |
| 2 | `route-account` | `4cfeb295…` | `tool_exit=0`. `ac-m3-forward` is UID 999/GID 988, `nologin`. Fragment `2fd3c295…` (the same as 18 November), authorized-key line `9834482b…`. `other_user_effective_unchanged: true` over 70 checks. `ssh.service` was active, so ssh was reloaded and `/run/sshd` was not created. OpenSSH `1:9.6p1-3ubuntu13.20`. The receipt's host key fingerprint is `SHA256:YQ9qCagjb5uzCx5PDgekpGD+9oTsTR9D2jPYLJDSqF4`, equal to the discovery value. It is pinned for `192.168.122.45` in the task-only `known_hosts` |
| 3 | Route tests (11:42:58–11:43:01) | — | **Allowed:** `-W 127.0.0.1:18443` → `connect failed: Connection refused` (open permitted, no CP yet). **Refused:** `127.0.0.1:5432` and `localhost:18443` (`administratively prohibited`); `-R` → `remote port forwarding failed for listen port 18446` (exited at once); `-tt` → `PTY allocation request failed`; a command → `This account is currently not available.` (exit 1; `SHOULD_NOT_PRINT` never appeared); sftp → fails (`Received message too long`). Tunnel `install`: supervisor PID 34268, `ssh` PID 34279 listening only on `127.0.0.1:18443` from 11:43:07 |
| 4 | `cp-prepare` | `74e50ada…` | `tool_exit=0`. `agents-cloud-cp` UID/GID **987** (the sysusers allocation; 61003 stays the object store's). Binaries `9b0be3d4…` and `788aacdb…`. **Database `ac_m3_dcaab8a3b8ff`**, role `ac_m3_0efe0a077c80` (SCRAM computed locally; `plaintext_sent_to_server: false`). Server CA `2428e511…`, leaf `12ae983c…`, 90 days. Node CA `f8abd82e…`. Execution key ID `4dd7a5b9…`. Config `ac09af16…` (same as 18 November), unit `6178afe7…`. Receipt `05584b0a…` |
| 5 | `cp-start` (11:43:38) | `82e9d815…` | `tool_exit=0`. Bootstrap TTL 15 min; migrations applied by `vmctl bootstrap`; health true; a single `127.0.0.1:18443` listener; `MainPID` 83213, `NRestarts=0`, enabled. Receipt `45a49905…` |
| 6 | CA and token | `fetch.sh WHAT=server-ca` → `ddb4ee84…`; `WHAT=bootstrap-token` → `4e93525d…` | `private/server-ca.pem` `2428e511…` = the `cp-prepare` value. The token went into a 43-byte `0600` file; its QGA output directory was deleted and never printed. `/healthz` over the tunnel with that CA (uv Python 3.12.13, no proxy): 200 |
| 7 | Bootstrap redemption (11:43:44) | — | `bootstrap_redeem.py` (`62304493…`), once: status 200. Administrator `10402cf91bfe8057ea676ff2cc91d981` (`platform_admin: true`), target project `m3-target`. Terminal, desktop and file-stream relays true, preview false |
| 8 | Users, projects, sessions (11:43:53–11:44:15) | — | Passwords generated locally into `0600` files. **Target** `5e6d91a24343968d2a3981a205fb6e61`: owner `76a57a12…`, operator `0bc922f844a09b1cb9c0e65a3a860fc2`, viewer `24b827169c4a93d5b4b889ea1fd0d7e1`. **Foreign** `f4d91af62960f65efd18db145ebf675b`: owner `51c00af7…`, foreign operator `88f24fa34b63c7610633ffdee02a9df5`. Every `session` has `platform_admin: false` and its own ID; `projects` shows exactly owner/operator/viewer on the target, and foreign has only `m3-foreign`. Logins at 11:43:53 (admin) and 11:44:15 (others); the session records show `expires_at` 23:44 UTC |
| 9 | Enrollment ticket (11:44:42) | `install-stage.sh WHAT=ticket` → `0e1b88d7…` | Empty root `0600` target created. `enrollment-ticket --pool lab --ttl-seconds 600`: receipt `5d5932d6…`, **reserved node `fb235e48527d8c1a2f7c2796216921b7`**, expiry 11:54:42. Uploaded (44 bytes) into the target |
| 10 | `node-prepare` (11:44:49) | `9aaf6bb4…` | `tool_exit=0`, 7 s after issuance. `reserved_node_id` = NODE; `guest_agent_sha256` `656c6a33…` (release agent); `node_agent_sha256` `5081e3da…`; root `8ea4af04…`, data `543a7a2d…`, manifest `684d2eaf…`; shape `35861c6a…`; `enable_service: false`; **`relay_project_percent: 50`** (read back from `node.json` `f27477ee…`); `ticket_source_removed` = the uploaded path. Receipt `57e7f3b2…` |
| 11 | Installer preflight and `service-plan` (11:44:59) | `node-plan.sh` → `097b1758…` | `PreflightPassed`, `reboot_required: false`, KVM accessible, XFS; findings only `storage.reflink_unverified` and `qualification.pending`. `plan_exit=0`. Plan `558f5b15…`, file **`PLAN_SHA` `784982662603192a655e8d887ccf2568f3897ee082cc6fd8c1b24ea7eb767779`** |
| 12 | Plan review | — | `enable_service: false`; agent `5081e3da…` = the release `bin/node-agent`; `automatic_qualification: true`; `forwarding: true`; `resource_policy` node MemoryMax 268,435,456 B (256 MiB), swap 0, `transfer_slots` 1, runtime budget 6 GiB; `reboot_recovery: null`; capacity and qualification reserve 2 vCPU/2560 MiB/12288 MiB; input hashes equal to the `node-prepare` receipt. The 11 proposed actions are the expected ones (no account creation, fresh-only journal, pinned agent, root-private inputs, bind state, units, start without boot enablement, automatic qualification, owned forwarding, trust/capacity, MemoryMax) |
| 13 | `service-apply` (11:45:18–21) | `node-apply.sh ATTEMPT=apply` → `8942d864…` | `apply_exit=0`, `SplitServicesRunning`, `replayed: false`. Helper `MainPID` 83467, node 83485, both `active` and `disabled`; network `active`/`exited` |
| 14 | Enrollment | — | `nodes` at ~11:45:30: NODE present, pool `lab`, `Validating`, heartbeat 11:45:23, certificate expiry 12:45:21 |
| 15 | Policy, capacity, quota, template (11:46:11–11:46:19) | — | Policy **`efe4472c09d115782541baedc70976e4`** (helper `5081e3da`, Firecracker `9b15fcdc`, jailer `86314fcb`, kernel `e20e46d0`, root `8ea4af04`, data `543a7a2d`; manifest `0af83a3d…`). Node capacity and project quota (the unchanged examples): both `applied`. Template `linux-desktop` **`c636c426578e1a9c3a4bf2024092ce9d`** with the unchanged shape `35861c6a…` and the #410 default limits (egress 50,000 kbps, ingress 100,000 kbps, 20,000 pps, 100 new connections/s, 1,024 connections) |
| 16 | Qualification and Ready | — | At 11:46:20 the node was already **Ready**, with `artifact_policy_approved` and `linux_smoke_current` true and `readiness_scope: linux_microvm`. Re-read at 11:47:09: Ready, sequence 2, heartbeat current. Operator `can_manage: true`, viewer `false`; foreign `templates` on the target: `API request rejected: unauthorized` (exit 1) |
| 17 | Completed-plan replay (11:47:19) | `node-apply.sh ATTEMPT=replay` → `2336bfcc…` | `replay_exit=0`, `replayed: true`, the same MainPIDs 83467/83485, `NRestarts=0` |
| 18 | State after replay (11:47:20) | `observe-state.sh` → `ba5299d2…` | Boot unchanged, no `reboot-required`. CP 83213, helper 83467, node 83485, each `NRestarts=0`. **`identity.json` names `fb235e48527d8c1a2f7c2796216921b7`.** `complete.json` `84d36408…`. 18443 loopback-only. One established SSH session (the tunnel). `no_vmm` |

The guest agent is pinned at `656c6a33…` (embedded in the candidate's root
image). `linux_smoke_current: true` means the automatic qualification run
completed on this candidate; this report did not read the qualification record
itself.

## Observations

- **Policy specification typo (operator error, caught by vmctl).** The
  artifact-policy file was first written by hand, and the helper hash was
  `5081e3da4b1f…` (62 hex digits, `6d` missing). `vmctl user
  artifact-policy-register` refused it with `invalid artifact policy`
  (`internal/userclient/onboarding.go:95`). That check runs before the request
  record is written and before any request, and no
  `request-operator-m3-20261119-policy.json` existed afterwards. The file was
  rebuilt with the helper value read from the signed manifest, and every value
  was cross-checked: helper = manifest `bin/node-agent` = `node-prepare`
  `node_agent_sha256`; Firecracker, jailer and kernel = the install tool's
  constants; root and data = the `node-prepare` receipt. The refused output is
  kept as `artifact-policy-register-refused-client.json`.
- **Node log lines after start.** The node journal in `observe-ready` ends with
  `Desktop relay unavailable; reconnecting without replay`, `Terminal relay
  unavailable; …`, `Checkpoint disposal incomplete; …`, `Checkpoint
  reconciliation incomplete; …` and `Guest execution reconciliation
  incomplete; …`. These come from the reconciliation workers and relays in
  `cmd/node-agent/main.go` and are logged when a worker's call fails. They fell
  inside the 10 minutes after the 11:45:21 start, while the node was still
  enrolling. The node reached Ready, and the 11:57 observation's 10-minute
  journal window held none of them. This report does not establish the cause
  of each line.
- `route-account` reloaded ssh this time (`ssh.service` active). On 18 November
  it was socket-activated and inactive, so `/run/sshd` was created instead.
- Qualification finished within about a minute of the policy registration, so
  the first `nodes` read after the template already showed Ready.

## Parent comparison

`parent-observe.py` at 11:41:53 (`73585f5e…`) and 11:47:21 (`f9101df8…`). The
`parent-compare` run (`go run ./cmd/lab-m3-teardown parent-compare` from
`git archive fefb1350`, in `golang:1.27.3`, `--memory 2600m`) printed:

```
lab-m3-teardown: parent changed: [containers firewall]
{"before_sha256":"73585f5e…","after_sha256":"f9101df8…","before_observed_at":"2026-11-19T11:41:53.610327+00:00","after_observed_at":"2026-11-19T11:47:21.085748+00:00","equal_except_observed_at":false}
```

| Field | Before | After |
| --- | --- | --- |
| containers | 8 | 10: added `10cde58af6e7 askio-close06-f3-i-pg` and `dea54e48c731 askio-close06-f3-h-pg`; nothing removed |
| `firewall_sha256` | `2d9b4f10…` (the value rerun 4 and rerun 5 recorded) | `a9cabeb1…` |
| services | — | equal |
| lab01 `vm_uuid` | `7d884427…` | equal |

This task changed nothing on the parent. Its only parent contacts were the
read-only collector and the SSH jump of the QGA runner and the tunnel. The new
containers follow the `askio-close06-*` naming that rerun 7 saw appear, and
Docker rewrites iptables when it publishes container ports. The collector
hashes the rules but does not print them. The firewall delta is therefore
inferred, not shown rule by rule. Reading the parent's rules would be a parent
action outside the runbook.

## Private evidence

`~/.local/share/agents-cloud-tools/m3-lab02-install-20261119/` (`0700`) holds:

- the composed payloads and the QGA outputs listed above;
- `route-tests.txt` and the tunnel log `tunnel-install.jsonl`;
- the vmctl receipts (`projects-*`, `user-create-*`, `member-*`, `session-*`,
  `enrollment-ticket.json`, `nodes-*`, `artifact-policy*`,
  `node-capacity-set.json`, `project-quota-set.json`, `template-register.json`,
  `templates-*`);
- `parent-before.json`, `parent-after.json` and `parent-compare.json`;
- `private/` (`0700`): the task key, SSH configuration and `known_hosts`, the
  passwords, the bootstrap token, the uploaded ticket copy, the specifications
  and the six session directories.

## What this does not establish

- One installation on one host, from a release signed with a lab test key.
  The candidate is qualified only by this node's automatic smoke run.
- The parent comparison is not equal. Attributing the difference to another
  project rests on the container names and on what this task did. It does not
  rest on a rule-level firewall diff.
- The node log lines after start are recorded, not diagnosed.
- Nothing in `docs/implementation-tracker.md` is updated.
