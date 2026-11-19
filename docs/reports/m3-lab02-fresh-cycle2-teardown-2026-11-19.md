# Lab02 fresh-cycle 2 teardown of the 19 November installation (O-6, r3), 2026-11-19

**Result: pass.** On 2026-11-19 from 16:42 to 16:46 UTC, teardown revision r3
removed the installation that fresh-cycle phase D made that morning
([install report](m3-lab02-fresh-install-2026-11-19.md)). It ran as written in
[Fresh-cycle 2 teardown](../runbooks/m3-lab02-fresh-cycle.md#fresh-cycle-2-teardown-the-19-november-installation-o-6-revision-r3),
with its [Conventions](../runbooks/m3-lab02-fresh-cycle.md#conventions-for-every-phase)
and A pre-checks.

- Both r3 builds were byte-identical and equal to the pin `ba5e392c…`.
- The plan review passed every checklist item. Its journal hash
  `d4f14879…` is recorded here for the first time.
- Apply ran once (H1 fixed to `revoked`, H2′ = `drop`).
- The independent observation shows `absent_failures=0`, and the parent
  comparison is equal.
- lab02 stayed on boot `d7a1d856…`. There was no reboot and no
  `reboot-required`.

Nothing was purged. H3′ = `purge` is pending, because no reviewed purge tool
exists yet. [Archived secrets for the purge step](#archived-secrets-for-the-purge-step)
lists what it has to cover.

The runbook's step 10 names this report `m3-lab02-fc2-teardown-<DAY>.md`. The
task brief named this file, so this is the report that step asks for.

## Human inputs (verbatim, user, 2026-11-19)

| ID | Answer as given | Effect here |
| --- | --- | --- |
| H1 | "revoked (node fb235e48… was revoked in rerun 9 F/C; r3 verifies from the DB snapshot)" | Fixed by `teardown-fc2-run.sh` (`--revocation revoked`). No decision record was staged and nothing was revoked. The plan's read-only snapshot shows the node `Revoked` |
| H2′ | "drop (drop this install's database after the tool's verified dump)" | `DATABASE=drop`. Database `ac_m3_dcaab8a3b8ff` and role `ac_m3_0efe0a077c80` were dropped after dump `9dcd9629…` |
| H3′ | "purge — BUT there is no committed purge tool: run the teardown with the secrets archived exactly as the tool does (do NOT purge anything by hand); the purge is a separate reviewed step another delegate is building; record H3′=purge-pending in the report" | **H3′ = purge-pending.** The tool archived everything into the four `m3-20261119` anchors. Nothing was purged, on lab02 or on the Mac |
| H6′ | "teardown window approved now" | Window run 16:42–16:46 UTC. The r3 PR (#474) and its pins PR (#477) were already merged |

## Inputs

- **Checkout `K`**: a clean worktree at `origin/codex/network-retention-integration`
  `ebe43da03b2dbd4397225c3d534ea5a97a058cb3`, the tip at the start (the merge of
  PR #478). `git status --porcelain --ignored` was empty. `b9cf99a7` is an
  ancestor.
- **Pins**: all matched before first use.

  | File | SHA-256 | Pin |
  | --- | --- | --- |
  | `qga.py` | `47478b0b…` | = |
  | `upload.py` | `e0832e63…` | = |
  | `parent-observe.py` | `9c2fc155…` | = |
  | `teardown-fc2-stage.sh` | `7550b152eadc247e57c9d1f325156a664007d489d7dea28805c070305f567792` | = |
  | `teardown-fc2-run.sh` | `30ea4b1f62406c5744630a2c79e26d7217644c13efcd1b663465a8840202f27e` | = |
  | `teardown-fc2-observe.sh` | `bb4be2aa9d72ea093b48b9fc7756232749824622bc6e5fda13635a2b6f249a4e` | = |
  | `test_m3_lab02_fresh.py` | `074846169e2c8d277644fa94bb2fb690d1259cc0f8ec4c0ba63a5966b96d254e` | = |
  | `observe-state.sh` | `e53b9aa9…` | = ([m3-loopback-origin](../runbooks/m3-loopback-origin.md#lab02-qga-payload-and-operator-helper-pins)) |
  | `observe-tunnel-closed.sh` | `449c3b7f…` | = |
  | `observe-service-cgroups.sh` | `53d38607…` | = |

  All 21 rows of the fresh-cycle pin table matched (checked by script). #478
  changed only the pin rows of `observe-revoked.sh` (`387de0ff…`),
  `observe-terminal.sh` (`6f4de6ad…`) and the operator-helper test file
  (`git diff --stat f01b9f1d ebe43da0`: two runbooks, no script), and this
  window sends none of them. Both `teardown-fc2-*` payloads under `K` carry
  `TEARDOWN_SHA=ba5e392c…`.
- **Lab gate**: it read `open: fresh cycle D–F finished …` at the start. It was
  set to `closed: fresh-cycle 2 teardown in progress (2026-11-19T16:42:34Z)`. The
  operator's own Docker runs (the r3 builds and the parent comparison) ran
  under its own hold, as A.3 allows. At the end it was set to
  `open: fresh-cycle 2 teardown finished — r3 applied (manifest 0950696e, DB dropped), observation absent_failures=0, parent equal (2026-11-19T16:46:07Z)`.
- **Evidence**: `~/.local/share/agents-cloud-tools/m3-lab02-teardown-fc2-20261119/`
  (0700, new). It holds each composed payload, its QGA output directory
  (`payload.sh` byte-equal to the composed file, `stderr.txt` empty for all
  eight sends), the binary, both parent observations and `parent-compare.txt`.
- **Tunnel**: none. The optional step 2 (the API cross-check) was not run, so
  the name `teardown-fc2-20261119` was not used. The tool's own read-only
  database snapshot is the revocation evidence.

## Step 1: pre-checks and baseline (16:42–16:43 UTC)

| Check | Result |
| --- | --- |
| A.1 power | `Now drawing from 'AC Power'`. `AppleClamshellState = Yes` and `AppleClamshellCausesSleep = No` (external display). `CPU Graphics Audio Network`. The newest Sleep/DarkWake line is 2026-11-19 02:34:06 +0200 (00:34 UTC, 16 h earlier). The 08:43:56 +0200 line is a FullWake. **pass** |
| caffeinate | `caffeinate -dims -t 7200` (`WINDOW_S=7200`), PID 34002, from 16:42:35Z. Its assertions were listed. It was killed at 16:46Z, after which no assertion of PID 34002 remained. The one remaining caffeinate assertion is another process's (`-w 8103`) |
| A.2 port 18443 | no listener, `lsof_exit=1`. **pass** |
| A.3 Docker | Colima 29.2.1, 4 GiB VM; `golang:1.27.3` `e519d3b0…`. Other projects' containers were running, so each container was capped at `--memory 2600m` |
| Lab gate | it began with `open`. **pass** |
| parent before | `parent-before.json` sha256 `9ed6b613ccb58c5b01114d454ce29f0e21b3a561006a3d3f8f80ed6a51da393b` (16:43:00Z) |
| `observe-state.sh` (composed `ba5299d2…`, output `5515b5cc…`) | boot `d7a1d856…`, no `reboot-required`. CP `MainPID=85295` active, `NRestarts=0`. Helper 83467 active. **Node `failed`/`failed`, `MainPID=0`, `NRestarts=5`.** Network `active`/`exited`. `identity.json` names `fb235e48527d8c1a2f7c2796216921b7`. `complete.json` `84d36408…` (unchanged since rerun 9). 127.0.0.1:18443 listener, `ip_forward` 1, `no_vmm`, 0 established SSH. **pass** |
| `observe-tunnel-closed.sh` (composed `df8f2da5…`, output `cdd76e10…`) | 0 established SSH, `no_forward_procs`, no `/run/user/999`, user 999 not logged in. **pass** |

lab02 was in the state the rerun-9 report left at 12:50:35 UTC.

## Step 3: cgroup observation (16:43:08Z)

The composed `observe-service-cgroups.sh` is `4b5fc52b…` (byte-equal to the
B.2r send: nothing was prepended). Its output is `ea9ed73c…`, with `qga_exit=0`.

| Runbook expectation | Observed | |
| --- | --- | --- |
| CP `main_proc_cgroup=0::/system.slice/agents-cloud-control-plane.service;` | same; `MainPID=85295`, unit cgroup `procs_count=1`, `subtree_control=[]` | = |
| CP all four IDs the `cp-prepare` receipt's (987) | `Uid: 987 987 987 987;Gid: 987 987 987 987;` | = |
| CP exe `9b0be3d4…` | `9b0be3d47e4c2891fbaf84a509a862a68c0c3eab0dd3d4975ca41d084cbb464c`; argv `… --terminal-relay --desktop-relay --file-stream-relay` | = |
| helper in `…/agents-cloud-helper.service/supervisor` | `main_proc_cgroup=0::/system.slice/agents-cloud-helper.service/supervisor;`; unit 0, `persistent` 0, `smoke` 0, `supervisor` 1 (`pid=83467`) | = |
| helper `Uid: 0 0 0 0;Gid: 61002 …` | `Uid: 0 0 0 0;Gid: 61002 61002 61002 61002;` | = |
| helper exe `5081e3da…`, `main_cmdline` `/opt/agents-cloud-services/releases/5081e3da…/node-agent helper --config /etc/agents-cloud-services/helper.json` | same (exe `5081e3da6d4b1f6d14555acb74a80a182b10405bd5b9699baf7b1afb76fb449f`) | = |
| node `ActiveState=failed`, `main_pid_none`, empty `ControlGroup` → `control_group_unexpected=[] (tree not read)` | `failed`/`failed`, `NRestarts=5`, `ControlGroup=`, `main_pid_none`, `control_group_unexpected=[] (tree not read)` | = |
| `owned_processes=2` (the CP and helper main PIDs) | `owned_processes=2`: 83467 (`supervisor`), 85295 (CP) | = |
| `other_processes=1`: the object store, PID 1011, exe `fa936e61…`, same argv as B.2r | PID 1011, `cgroup_line=0::/system.slice/agents-cloud-local-object-store.service`, 61003 ×4, exe `fa936e61bfb11f33c1f823045c4007e7da4b8b38bb6adc3b970f132d832e805b`. The argv was compared by script with the runbook's argv line (leading indentation stripped, the payload's trailing space removed): `argv_equal` | = |
| object store unit | `active`/`running`, `MainPID=1011`, `NRestarts=0`, started 2026-11-17 07:44:39 UTC, unit cgroup `procs_count=1`, no child | = |
| three runtime roots `absent` | `absent agents-cloud-m0`, `agents-cloud-helper-smoke`, `agents-cloud-helper-persistent` | = |

## Step 4: r3 binary build (16:43:43–16:44:20Z)

This is the runbook command, run twice: `git archive b9cf99a78e1a6c5efd7e6f9061dacb0d4ba3f5be | docker run -i --rm --memory 2600m golang:1.27.3 … go build -trimpath -buildvcs=false -o /tmp/lab-m3-teardown ./cmd/lab-m3-teardown`.

| Build | Exit | SHA-256 |
| --- | --- | --- |
| 1 | 0 | `ba5e392c4d9123acbf12f56251b8cdb7ba56a257a13b9e24a92ecf8a77e24059` |
| 2 | 0 | `ba5e392c4d9123acbf12f56251b8cdb7ba56a257a13b9e24a92ecf8a77e24059` |

`cmp` found the two builds identical. They equal the r3 pin. The binary is
11,635,045 bytes.

## Step 5: stage (16:44:2x–16:44:3xZ)

| Send | Composed sha256 | Result |
| --- | --- | --- |
| `teardown-fc2-stage.sh WHAT=dirs` | `ca39900e98027850d80941e250c5dddd57bc03eba91572922762ef7f8e1e0f3d` | `root:root 700 /opt/agents-cloud-lab/m3-teardown-20261119` and `…/teardown-r3`; `teardown_fc2_stage_dirs_done` |
| `upload.py` → `/opt/agents-cloud-lab/m3-teardown-20261119/teardown-r3/lab-m3-teardown` (16:44:28–31Z) | — | `uploaded 11635045` |
| `teardown-fc2-stage.sh WHAT=binary` | `cf8941dba622edb623331061bf5d12680acc75cbd146af39ddf158e9b88a4fa2` | `…/teardown-r3/lab-m3-teardown: OK`, `root:root 500 1 11635045`; `teardown_fc2_stage_binary_done` |

## Step 6: plan and review (16:44:42Z)

- **Payload**: `teardown-fc2-run.sh ACTION=plan DATABASE=drop`, composed
  `654d94a7599e8fac49364a326a57563d47f48ae02408bce4678443e57c3b5032`.
- **Result**: `qga_exit=0`, the binary hash was `OK`, and stderr was empty.
  The output is `536367e5…`.
- **Manifest**: written to `/opt/agents-cloud-lab/m3-teardown-20261119/state/manifest.json`.
  **Its SHA-256 is `0950696edfb0a3621300f9af7210de97b642ed2d86a63c41fd8351e697af266c`.**
- **Install journal** (first recorded here, as the #474 review asks):
  **`d4f1487915e5c0f474c02caf5d82f28830e015122821b478cbd940a14f6d4f1a`**, 57 lines.

| Checklist item (runbook step 6) | Plan output | |
| --- | --- | --- |
| `installation: m3-20261119` | `installation: m3-20261119` | = |
| allowlist names `m3-install-f18bcf15-20261119`, anchors `…-m3-20261119`, state `…/m3-teardown-20261119/state` | `10-archive-13` moves `/opt/agents-cloud-lab/m3-install-f18bcf15-20261119` to `/opt/.agents-cloud-recovery-m3-20261119/install-tool`. Step 09 creates the four `…recovery-m3-20261119` anchors. `state: /opt/agents-cloud-lab/m3-teardown-20261119/state` | = |
| `install_journal`: 57 lines, `first_time` ≥ 11:42:39, `last_time` ≤ 11:48:00, `ticket_source` `/opt/agents-cloud-lab/m3-install-f18bcf15-20261119/node.ticket`; record `sha256` | 57 lines, `first_time` `2026-11-19T11:42:39Z`, `last_time` `2026-11-19T11:44:52Z`, `ticket_source` as expected. `sha256` `d4f14879…` (above). The binding line names the per-command windows (route-account 11:42:39, cp-prepare 11:43:20, cp-start 11:43:38, node-prepare 11:44:49) and the exact byte form | = |
| `install_receipts_sha256` equal to the four full values | `route-account` `bd40d0f0c286f41d4975bf9950bfe2375af4ebf4c3179f5a8a220c3f1db524bb`, `cp-prepare` `05584b0adb0c9bd5d6fe0daf6b4cb8dd0d9faf53b21f31edd4a4d2b638016c1d`, `cp-start` `45a499052a5089b394b17a1d186885cc562fe8e041050aabd5796fc025626dd4`, `node-prepare` `57e7f3b2ca1d1591752b8a29d1e6d5f61019f4129dd712a2ae726e0146c3dea6`. Each equals `Install20261119` in `internal/m3teardown/spec.go:259–262` at `b9cf99a7` | = |
| route-account ssh-active form | `binding: route-account ssh.service was active and reloaded (journal reload ssh.service; no /run/sshd created)`; `ssh_service_active: true` | = |
| `control_plane_account` `{"name":"agents-cloud-cp","uid":987,"gid":987,…}`, equal to the install report's `cp-prepare` row and step 3 | `{"name":"agents-cloud-cp","uid":987,"gid":987,"gecos":"Agents Cloud control plane","home":"/nonexistent","shell":"/usr/sbin/nologin"}`. The install report and step 3 both show 987 | = |
| `relay_project_percent: 50` | `50` (receipt and `node.json`) | = |
| `control_plane.nodes` exactly `[{"id":"fb235e48527d8c1a2f7c2796216921b7","pool":"lab","state":"Revoked","revoked":true}]` | exactly that | = |
| `machines_not_deleted: 0`, every hold and `checkpoints_open` 0, `schema_present: true` | `machines: 2`, `machines_not_deleted: 0`. Machine, checkpoint, snapshot and publication reservations unreleased: 0. Transfer references unreleased: 0. `checkpoints_open: 0`. `public_tables: 102`. `schema_present: true` | = |
| `revocation: "revoked"`, `revocation_decision: null`, `database` = H2′ | `revoked`, `null`, `drop` | = |
| services: CP 987/987 in `/system.slice/agents-cloud-control-plane.service`, node in `/system.slice/agents-cloud-node.service`, helper in `…/agents-cloud-helper.service/supervisor`; `helper_delegated_cgroup: true` | same. The exe, exe sha and argv of the CP and helper equal step 3. The node's recorded argv is `node-agent run --ensure-enrolled --config /run/credentials/agents-cloud-node.service/node.json`, UID/GID 61002. `helper_config_sha256` `fe4f99c0…`, `helper_delegated_cgroup: true` | = |
| `install_secret_inputs_unhashed` exactly `["/etc/agents-cloud-services/ticket"]` | same | = |
| `orphaned_ownership_after_account_removal` empty | `null`. This is a nil `[]string`: `plan.go` only appends found paths, and `main.go:132` prints the field as it is | = |
| `entries`: 21 rows; `/var/lib/agents-cloud-node` optional, every other row present | 21 rows (`10-archive-00`…`20`), all `present: true`, including the optional `node-mount-target` | = |

Nothing else was sent to lab02 between the plan and the apply.

## Step 7: apply (16:45:11–16:45:20Z)

- **Payload**: `teardown-fc2-run.sh ACTION=apply MANIFEST_SHA=0950696e…`,
  composed `ed811ba1c00a5f7b61da7af9a0adeb0558cd5649ac4067f0993bd90b9d2c57f7`.
- **Result**: one send, `qga_exit=0`, binary hash `OK`. The tool started at
  16:45:12Z and stderr was empty. The output is `b462b30a…`.

The receipt is the tool's own record. It is not the absence evidence.

| Field | Value | Expected |
| --- | --- | --- |
| `version` / `installation` | `2` / `m3-20261119` | = |
| `manifest_sha256` / `install_journal_sha256` | `0950696e…` / `d4f14879…` | = plan |
| `revocation` / `node_revoked` | `revoked` / `true` | = |
| `control_plane_account` | `agents-cloud-cp` 987/987 | = |
| `control_plane_at_plan` | equal to the plan's `control_plane` | = |
| `stopped_units` | node, helper, network, control plane (in that order) | = |
| `database_dump` | `/opt/agents-cloud-lab/m3-teardown-20261119/state/database.dump`, sha256 `9dcd9629a9598e89d00d31fae60225a9c985dbbfc9acc118e9f097b106b38caa`, 539,463 bytes, `pg_restore --list` sha256 `2beea8bd…`, 102 tables, 102 `TABLE DATA` | — |
| `database` / `database_present` | `drop` / `false` | = H2′ |
| sshd | `sshd_reloaded: true`, `sshd_other_accounts_unchanged: true` | = (ssh.service active) |
| `archived` | 21 entries, each `present: true` (inventory sha256 prefixes in [the next section](#archived-secrets-for-the-purge-step)) | = plan |
| `anchors` | `/etc/.agents-cloud-recovery-m3-20261119`, `/opt/.agents-cloud-recovery-m3-20261119`, `/var/lib/.agents-cloud-recovery-m3-20261119`, `/var/lib/agents-cloud/.recovery-m3-20261119` | = |
| `accounts_removed` | `ac-m3-forward`, `agents-cloud-cp`, `agents-cloud` | = |
| absences | `services_absent`, `install_paths_absent`, `listener_absent`, `forwarding_removed` all `true` | = |
| `forwarding_snapshot` | boot `d7a1d856…`, kernel `6.8.0-149-generic`, `ip_forward` 0, `all/forwarding` 0 | — |
| other | `left_in_place: {}`, `unrelated_running_services_added: []`, **`runtime_acceptance: false`**, `independent_observation: required` | = |

`left_in_place` is `{}`, where the r2 receipt of 19 November listed `/run/sshd`.
That is the r3 ssh-active form: route-account did not create `/run/sshd`
(`run_sshd_created: false`), so the teardown owns no `/run/sshd` decision.
The observation shows `/run/sshd` present, owned by ssh.service.

## Step 8: independent observation and parent comparison (16:45:27Z)

- **Payload**: `teardown-fc2-observe.sh DB=drop CP_ID=987` (`CP_ID` from the
  plan's `control_plane_account.uid`), composed
  `49974fd74658811d2efccde3a0e9889d5aab82bb8e5d977fd025ead308580a37`.
- **Result**: `qga_exit=0`, boot `d7a1d856-0f6c-4926-9782-064907e41b68`. The
  output is `600dc707…`.

| Runbook pass item | Observed | |
| --- | --- | --- |
| `absent_failures=0` (including `/run/credentials/agents-cloud-node.service`) | `absent_failures=0`. All 20 listed paths are `absent`, including `/run/credentials/agents-cloud-node.service`, `/run/agents-cloud-helper`, `/run/user/999` and `/opt/agents-cloud-lab/m3-install-f18bcf15-20261119` | = |
| four units `not-found`/`inactive` | CP, node, helper, network: `LoadState=not-found`, `ActiveState=inactive` | = |
| no 18443 listener | none | = |
| four `m3-20261119` anchors root `0700` | `root:root 700` ×4 | = |
| release `extracted/` and candidate present | `root:root 755 …/release-m3-85718976-20261119/extracted`; `root:root 700 …/desktop-images/candidate-tdhzf2wX` | = |
| no account or group for the three names, 999, `CP_ID` (987) or 61002 | nothing printed (passwd: the three names, 999, 987, 61002; group: the three names, 988, 987, 61002) | = |
| `ip_forward=0`, empty nft ruleset, 0 iptables rules, no `ac*` namespace | `ip_forward=0`, empty ruleset, `iptables_rules=0`, no namespace | = |
| `sshd_t_ok` | `sshd_t_ok`; `sshd -T` sha256 `3c0ae89a…`, equal to the 19 November r2 observation of the same host | = |
| database and role listings empty for `drop` | no `ac_m3_*` database and no `ac_m3_*` role | = |
| dump hash equal to `state/complete.json` | `9dcd9629…` = the apply receipt's `database_dump.sha256`. `dump_table_data=102`, the receipt's `table_data`. See the note after this table | = |
| object store and PostgreSQL main PIDs equal to the plan's | object store `MainPID=1011` (= step 3). `postgresql@16-main.service` `MainPID=878` (= the post-teardown value of 19 November r2). The receipt shows `unrelated_running_services_added: []` | = |
| `/run/sshd` present, `/run/user/999` absent | `drwxr-xr-x root root /run/sshd` (Nov 18 06:24); `/run/user/999` absent | = |
| `no_vmm` | `no_vmm` | = |

**Dump and PostgreSQL notes.** The tool writes the apply receipt to
`state/complete.json` and prints it. No pinned read-only payload prints that
file, and none was improvised, so the receipt's dump hash was compared with
the one printed by apply. The plan's PostgreSQL PID is bound in the private
manifest, and the tool's guard re-checks it before every mutating step. No
public observation in this window prints the plan's PostgreSQL PID, so 878 is
compared with the r2 post-teardown value. It shows PostgreSQL was not
restarted between the two teardowns.

**Parent comparison.** `parent-observe.py` ran at 16:43:00Z (before) and
16:45:27Z (after). The comparison used `go run ./cmd/lab-m3-teardown
parent-compare` from `git archive b9cf99a7`, in `golang:1.27.3`, with
`--memory 2600m`:

```json
{"before_sha256":"9ed6b613ccb58c5b01114d454ce29f0e21b3a561006a3d3f8f80ed6a51da393b","after_sha256":"0164c42c8dfb48c3023a02e7054cf013b840c392fe41c4e74e1e6298b9f16619","before_observed_at":"2026-11-19T16:43:00.172775+00:00","after_observed_at":"2026-11-19T16:45:27.715723+00:00","equal_except_observed_at":true}
```

**Equal.** This window sent the parent nothing but the read-only collector and
the QGA SSH jumps.

## Step 9: Mac cleanup (16:45:59Z)

`mv -n` moved the 19 November task key (`m3-forward-key` and
`m3-forward-key.pub`), `m3-guest-known-hosts` and `task-guest-ssh.conf` out of
`$I1/private` (`~/.local/share/agents-cloud-tools/m3-lab02-install-20261119/private`).
They went into the new 0700
`~/.local/share/agents-cloud-tools/m3-lab02-install-20261119-retired/` and were
archived, not deleted. None of the four remain in `$I1/private`.

- The public key is `b3695e28eb687a3020afe44cdc5be41068fc59fe168b2822d0483064cecd4b64`
  (= the sealed `m3-forward.pub` pin), fingerprint `SHA256:n9L9/cE9…` (= the
  install report).
- `m3-guest-known-hosts` is `5c0fae64…` and `task-guest-ssh.conf` is `6eed40cb…`.

## Archived secrets for the purge step

**H3′ = purge-pending.** This section is input for the separate reviewed purge
step. Nothing here was read, listed or changed on lab02 beyond what the pinned
payloads printed. The anchor contents were not listed in this window. The
file names below come from the install tool frozen in r3
(`internal/m3teardown/testdata/install-20261119/m3_lab02_install.py`, =
`f18bcf15…`), the node client source and the plan's
`install_secret_inputs_unhashed`. A purge tool should bind them to the
manifest's per-entry inventory (`state/manifest.json`, `0950696e…`), not to this
list.

### The four anchors (root 0700, created by step 09)

- `/etc/.agents-cloud-recovery-m3-20261119`
- `/opt/.agents-cloud-recovery-m3-20261119`
- `/var/lib/.agents-cloud-recovery-m3-20261119`
- `/var/lib/agents-cloud/.recovery-m3-20261119`

### Secret-bearing archived entries

| Archived target (receipt inventory sha256 prefix) | Source | Secret material (from source) |
| --- | --- | --- |
| `/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration` (`10347ae1`, 13 paths) | `/etc/agents-cloud` | `private/database-url`: the role password of `ac_m3_0efe0a077c80`, a role this teardown dropped. `private/server-key.pem`: the CP TLS leaf key. `private/execution.key`: the execution signing key (key ID `4dd7a5b9…`). `private/node-ca/ca-key.pem`: the node issuer (node CA) key |
| `/var/lib/.agents-cloud-recovery-m3-20261119/server-ca` (`43630aee`, 6 paths) | `/var/lib/agents-cloud-m3-ca` | `ca-key.pem`: the server CA private key (cert `2428e511…`). The tool removed the leaf key from this directory, so the CP copy above is the only one |
| `/var/lib/agents-cloud/.recovery-m3-20261119/service-agent` (`b03a9376`, 41 paths) | `/var/lib/agents-cloud/service-agent` | the node identity of revoked node `fb235e48…` (`identity.json`, read as a secret by `internal/nodeclient`) and its certificate state |
| `/etc/.agents-cloud-recovery-m3-20261119/services-configuration` (`84af9a15`, 10 paths) | `/etc/agents-cloud-services` | `ticket`: the enrollment ticket copy (the plan's only unhashed secret input). It was redeemed and expired at 11:54:42Z |
| `/etc/.agents-cloud-recovery-m3-20261119/input-configuration` (`3c0b04b4`, 10 paths) | `/etc/agents-cloud-input` | `ticket`: the ticket copy that node-prepare moved in (`move_ticket`), if the product install left it there. `node.json` and `runtime-trust.json` (the execution public key) are configuration, not secrets |

### Archived entries without secret material (from source)

| Target (prefix) | Content |
| --- | --- |
| `…/etc/…/sshd-fragment.conf` (`4ae0cfbf`) | sshd fragment |
| `…/var/lib/…/forward-home` (`a326eebe`) | `authorized_keys` (public key line `9834482b…`) |
| `…/etc/…/agents-cloud-control-plane.service.enable-link` (`6317da8c`), `…control-plane.service` (`7ddf86c9`), `…node.service` (`5007465b`), `…helper.service` (`d97106cd`), `…network.service` (`57a21500`) | unit files and the enablement link |
| `…/opt/…/services-release` (`3725aa2e`), `input-binaries` (`a6b0eee0`), `control-plane-binaries` (`ecccbcb7`) | release binaries |
| `…/opt/…/install-tool` (`e0a25488`, 3 paths) | the install tool, the sealed public key and the tests. node-prepare removed `node.ticket` (`ticket_source_removed`) |
| `…/var/lib/…/node-mount-target` (`debbe109`) | empty mount target |
| `…/var/lib/agents-cloud/…/service-install` (`19a42957`), `service-network` (`cc8a0215`), `m3-desktop-runtime` (`cbf7eeb6`) | install records, network journal and desktop runtime workspace |
| `…/var/lib/…/install-journal` (`2552a5eb`) | journal and receipts. The tool writes "no secret values" to the journal, and the receipts name the CA key path, not its bytes |

### Outside the anchors, for the purge reviewer to scope

- **lab02**: `/opt/agents-cloud-lab/m3-teardown-20261119/state/database.dump`
  (`9dcd9629…`, root 0400). This is the full custom-format dump of the dropped
  database (102 tables), so it holds whatever credential material that schema
  stores. `state/manifest.json` holds inventories only; the teardown tests check
  that the manifest is free of secret bytes ([teardown runbook](../runbooks/m3-lab02-teardown.md)).
- **Mac, `$I1/private`** (kept by policy): `admin.password`,
  `operator.password`, `owner.password`, `viewer.password`, `foreign.password`,
  `foreign-owner.password`, `bootstrap.token`, `node.ticket` (the uploaded
  ticket copy), `fetch-token.sh` and the six `state-*` session directories.
  `server-ca.pem` is public. The CP that accepted these credentials no longer
  runs, and its database is dropped.
- **Mac, `m3-lab02-install-20261119-retired/`**: the task private key
  `m3-forward-key`. Its account `ac-m3-forward` and its `authorized_keys` were
  removed from service on lab02 (the account deleted, the home archived).

## State left

- **lab02**, boot `d7a1d856…`, no reboot:
  - PostgreSQL (`MainPID` 878), with no `ac_m3_*` database or role.
  - The object store (`MainPID` 1011, untouched).
  - Both releases: `release-m3-f0544afa-20261117` and
    `release-m3-85718976-20261119` (`extracted/` present).
  - Both candidates: `candidate-bXdzgpYY` and `candidate-tdhzf2wX`.
  - The d03d, `m3-20261118` and `m3-20261119` anchors.
  - `/run/sshd` (owned by ssh.service) and the pre-existing GID-61002 `/run`
    entries, now unmapped.
  - Both teardown stages. `/opt/agents-cloud-lab/m3-teardown-20261119/` holds
    `teardown-r3/lab-m3-teardown` (`ba5e392c…`, root 0500) and `state/`: the
    lock, `manifest.json`, the step records, `database.dump` (0400) and
    `complete.json`.
  - No agents-cloud unit, listener, forwarding, account or VMM.
- **Mac**: no tunnel was opened. The task SSH material is retired as above.
  The caffeinate assertion has ended. The lab gate reads `open`.

The next installation (M5) is a fresh install with its own `Installation`
record and teardown revision.

## What this does not establish

- The tool's receipt is not the absence evidence. The step-8 observation and
  the parent comparison are.
- The anchor contents were not listed. The secret list above is derived from
  source, and the purge step must take its paths from the manifest inventory.
- The dump hash was compared with the apply receipt as printed. `complete.json`
  on lab02 was not re-read.
- The plan's PostgreSQL PID is not public. 878 is compared with the earlier
  post-teardown observation, and the tool's guard is what bound it.
- No product API view (optional step 2) was taken. Revocation rests on the
  tool's `REPEATABLE READ READ ONLY` snapshot, which was taken at plan, before
  the first stop and after the CP stop (`node_revoked: true`), and on the
  rerun-9 F/C evidence.
- H3′ = purge-pending: no secret was purged.
- Nothing in `docs/implementation-tracker.md` is updated. The runbook's status
  line ("reviewed source only; not run") is left for a follow-up docs change.
