# M3 on lab02, step 3 rerun: ordinary-user workflow (failed: browser executor killed by a VM-wide OOM)

18 November 2026, 07:21–07:36 UTC, on the [installation that is Ready](m3-lab02-install-2026-11-18.md).
This is the single rerun after the adapter upload-status fix (PR #390). The
[first run](m3-lab02-step3-run-2026-11-18.md) failed in the adapter's file stage.

**Outcome: failed.** The workflow ran once. It stopped in the first browser phase
(`initial`). The Colima VM that hosts the executor ran out of memory, and its
global OOM killer repeatedly killed executor processes; the container exited 137
before the adapter wrote any phase receipt or failure record. The container's own
768 MiB limit did not trigger an OOM. The runner reported `Browser worker ended
without acknowledgement` and kept the machine. The machine was settled with an ordinary `vmctl user delete`.
Nothing was rerun or worked around.

**Step 3 is not DONE.** Persistent M1 live-machine rediscovery (B) and node
revocation (C) were **not run**, because both require a passing workflow first.

## Tools and pins

Integration head `bc40b9174a99193b9809d7cdf59201afb662e31b` (it includes #390
`a135272e`, #387 `61c150fd` and #393 `bc40b917`), in a clean worktree.

| Item | Observed |
| --- | --- |
| `persistent_user_workflow.py` | `7c3f2d0d…`. The run's `runner_sha256` is the same value. It imports `desktop_fixture.py` `c827366b…` and `file_stream_browser_fixture.py` `368a643f…` |
| Runner unit tests | `test_persistent_user_workflow.py`: 14 OK under `/usr/bin/python3` 3.9.6, the interpreter the run used |
| Executor staging | `stage.py` `86a0136b…` staged into a **new** `0700` directory under the operator tools directory in HOME. Output: `executor_sha256` `88d9aa3e…` |
| Staged bytes | Every file equals [the pin table](../runbooks/m3-loopback-origin.md#executor-pins-for-the-step-3-rerun) and `staging-manifest.json`: `executor.py` `88d9aa3e…`, `guardian.py` `a49b122c…`, `entry.mjs` `4983f4e0…`, `validate.py` `bfedf6b1…`, `persistent_workflow_browser.mjs` **`f63aaf9a…`**, `snapshot_recovery_browser.mjs` `3d51bd49…`. The manifest records `live_config_created: false` and has **no** `adapter_source_commit`. The old adapter `78f7619e…` was not restaged |
| Staged `validate.py` | 7 of 7 passed, in 5.1 s. Every cleanup receipt reads `container_absent: true` and `error: false`, and the fixture directory was removed. Docker server 29.2.1, client 29.4.2, context `colima`, image `sha256:75e9e26c…` |
| Mac vmctl | `vmctl-darwin` `891e5325…` (from `f0544afa`) |
| Runner config | New file. Version 2, `stdio-v1`, origin `https://127.0.0.1:18443`. A new `0600` CA copy (`5c849675…`, the same server CA). `browser_executor_sha256` `88d9aa3e…`. Same profiles, projects and template as the first run, plus `hello` = `2.10-3build1` and a deadline of 3600 s. The work directory `run-1` is a new path that did not exist before the run. The config file is `3d03dd18…` and the executor `config.json` is `13b5a37a…`. Both are private and not in Git |
| Tunnel | The documented foreground command `ssh -F <task conf> -N -T -L 127.0.0.1:18443:127.0.0.1:18443 m3-lab02-forward`, run under the owned supervisor. Started 07:22:47; only the Mac's `127.0.0.1:18443` listened. Closed 07:35:17 |

## Preconditions (07:22–07:23 UTC)

- lab02 boot was `d7a1d856…` and there was no `reboot-required`.
- CP, helper and node were active with `NRestarts=0`, and no VMM was running. The CP listened on `127.0.0.1:18443` only.
- Node `a29b9f46…` was Ready (sequence 94), with policy approved and smoke current.
- The maintenance plan showed `machines: []`, `runtime_drained: true` and `retained_disks: 0`.
- The operator, viewer and foreign sessions were valid until about 18:27 UTC. Each answered `platform_admin=false` with its bound ID and exact role. No renewal was needed.

## Timeline of the single run (`run_id` `7b056b42…`)

| UTC | Runner / adapter stage | Evidence |
| --- | --- | --- |
| 07:23:31 | `identities` | `session` and `projects` exit 0 for all three roles; `templates` exit 0 |
| 07:23:32 | `create_pending` | One `create`, with the stable request `<run_id>-create`. Fresh machine `fffa517890ee1fb0246ec51627639775` (create operation `e5a27936…`) |
| 07:23:53 | Running | `runtime_started_at`; the runner waited for `running` and `runtime_current` at generation 1 |
| ~07:24:40–07:25:20 | `software_and_data` | Six guest execs, all exit 0: package absence, `apt-get install hello=2.10-3build1`, `/data` marker, boot ID, `dpkg-query` = `2.10-3build1`, marker readback |
| 07:25:21–07:25:37 | | CLI `file-upload` (64 KiB) then CLI `file-download`, both exit 0. Hash `fe175b7c…` matches (`persistence.initial`). The lab node logged this download's file stream at 07:25:35–37 |
| 07:25:3x | | Foreign `machines` on the target project: exit 1, a real authorization refusal. The runner credited it and moved on |
| 07:25:38 | `browser_initial` | The guardian created and started container `ac-m3-executor-5522519c…` |
| 07:27:02 | | First Docker `oom` event for that container (+84 s) |
| 07:27:23–07:32:10 | | Ten more `oom` events in total |
| 07:32:10 | Failure | Docker `die`, `exitCode 137`, `execDuration 392`, then `destroy` (`--rm`). The runner ended `RuntimeError: Browser worker ended without acknowledgement`, with `machine_may_remain: true` |

No phase receipt and no adapter failure record were written, and the runner's
`browser` map is empty. The guardian cleanup receipt reads `reason: owner_pipe_closed`,
`container_absent: true`, `error: false` and `error_stage: null`. No executor container remained.

**Adapter stage reached.** The adapter keeps its stage in memory and was killed
before it could record it, so the exact stage is unknown. The lab's node, helper
and CP journals for 07:25:30–07:33:00 show **no browser file stream**. The only
file stream is the runner's CLI download, which finished before the container
started. So the adapter never opened `file_browser`'s first download. It failed
during setup or `terminal_persistence`, or while waiting for a later one. In the
first run, terminal plus the browser download took about 26 s, with no OOM.

## M3 exit items

| Item | Outcome |
| --- | --- |
| Fresh create | **Pass.** One fresh scoped machine was admitted and observed running with `runtime_current` |
| Install of the initially absent `hello=2.10-3build1` | **Pass** through the product exec path: absence checked, install exit 0, `dpkg-query` = `2.10-3build1`. The browser terminal check was not recorded this time |
| Terminal and files (including browser upload/download) | **Not credited.** The CLI upload and download passed with an independent hash. No browser terminal check, browser download or browser upload was recorded. No browser file stream reached the node |
| Desktop reconnect | **Not reached** |
| Cold-start persistence | **Not reached** (no stop or start was issued) |
| Cross-project attach/ticket denial and session revocation | **Not reached** in the browser. The runner's foreign inventory denial passed (a real refusal), but that alone does not satisfy this item. Desktop-session revocation was not reached |

## Cause: the Colima VM ran out of memory (global OOM)

Recorded during the run:

- The executor fixes the container to 2 CPUs, `--memory 768m`, 128 PIDs and `--shm-size 128m`.
- Docker reported 11 `oom` events, starting 84 s after the container started, and then a `die` with exit code 137 at 392 s.
- The Colima VM has 4 GiB (no swap) and 6 CPUs. It was also running 15 unrelated containers at the time.

Established afterwards from the Colima VM's kernel journal (PR #396, see
[Executor memory and the shared Colima VM](../runbooks/m3-loopback-origin.md#executor-memory-and-the-shared-colima-vm)):

- Every kill of an executor process from 07:27:03 to 07:32:10 UTC was a **global**
  OOM (`constraint=CONSTRAINT_NONE`, `global_oom`). There was no memcg OOM: the
  container's 768 MiB limit did not trigger any kill.
- Chromium renderers (`oom_score_adj` 300) and helpers (200) were killed first,
  then node at 07:32:10, which matches the Docker `die` with exit 137. The Docker
  `oom` events are consistent with these kills being counted in the container's
  cgroup (`oom_kill`), whichever OOM killer made them.
- Unrelated postgres and Go `compile` processes were killed in the same minutes,
  so the VM as a whole was exhausted.

Nothing indicates that the adapter needed more memory than in the first run. A
loopback synthetic measurement of the same executor (PR #396, not lab
acceptance) peaked at 383–484 MiB of non-reclaimable memory across all three
phases, with no memcg OOM. Why the VM had less free memory than during the first
run is not recorded. Source reading of the #390 diff also finds no unbounded
loop before `file_browser`.

**Fix (PR #396, merged; adapter and its `stage.py` pin only, `executor.py`
unchanged at `88d9aa3e…`):** the
adapter refuses a phase before Chromium starts when the VM cannot fund the
container plus a reserve, records its stage and memory in a progress file that
survives a kill, and writes its failure record before closing the browser. It
also corrects the cross-project upgrade probe, which would not have trusted the
private CA. A rerun needs a quiesced VM, a new staging and validation.

## Settlement through ordinary product commands

| UTC | Action | Result |
| --- | --- | --- |
| 07:33:12 | Lab journals and processes (QGA, read-only) | The failure window shows only the CLI download stream. One firecracker (`e5a27936…`) is running. CP, helper and node have unchanged PIDs and `NRestarts=0` |
| 07:34:43 | `node-maintenance-plan` (admin, read-only) | One machine, running and current, with choices `stop`/`suspend_same_host`/`wait`, no refusals and `retains_disk: false` |
| 07:34:52 | `vmctl user delete … --request rerun2-settle-delete-fffa5178`, then `watch` | Operation `3341a49b…` `succeeded` with `scope: persistent_linux_delete`, `runtime_stopped: true` and `disks_removed: true` (deleted at 07:34:57) |
| 07:35:09 | Inventory, plan and nodes | The machine is `deleted`/`deleted`, with `checkpoint_held` and `cold_source_held` both false. The plan shows `machines: []`, `runtime_drained: true` and `retained_disks: 0`. Node Ready at sequence 114, policy approved, smoke current |
| 07:35:10 | Host (QGA, read-only) | No firecracker or jailer. Boot unchanged; no `reboot-required`. CP, helper and node have unchanged PIDs with `NRestarts=0`. `ip_forward=1` (the owned managed forwarding). 18443 on loopback only |

The first attempt to watch the delete failed locally: the Mac-side parsing passed
an empty operation ID, so `vmctl` returned `invalid user command flags`. The watch
was repeated with the operation ID from the delete reply. No product request was
repeated.

Transfers: the two CLI transfers exited 0 under the runner, which requires a
`committed` upload and a `released` download. The browser made no transfer. The
deletion's lifecycle join covers any record that was not acknowledged.

The helper's fleet directory keeps the journals and receipts of both deleted machines:

- `fleet/b888e3e5…` from the first run;
- `fleet/e5a27936…` from this run.

These belong to step 4.

The node's `identity.json` hash changed (`a3bb28ae…` → `678b7946…`), because the
file also stores the agent's `sequence`. It still names
`a29b9f4691c8a799a6e3359ac8bf3351`. The installer `complete.json` is unchanged
(`90c8cf1b…`).

## Parent, tunnel and Mac

- `parent-observe.py` (`9c2fc155…`) snapshots at 07:22 and 07:35 UTC are equal in every field: 8 containers, 54 services, firewall `2d9b4f10…`, lab01 UUID `7d884427…`. They also equal the first run's final snapshot.
- After the tunnel closed, by 07:35:48 lab02 had zero established SSH connections, no `ac-m3-forward` processes and no `/run/user/999`, and the user was not logged in.
- On the Mac, no listener remained on 18443 and no `agents-cloud.m3.executor` container remained.

The QGA payloads were read-only observations of the same kind as the reviewed
first run's:

- `observe-0` `e53b9aa9…`;
- `observe-fail` `634b1369…`;
- `observe-settled` `9d8c364b…`;
- `observe-tunnel-closed` (unchanged from the first run).

No lab mutation was made outside the product's `vmctl` commands.

Nothing touched lab01, the witness endpoint or any cloud resource. Secrets stayed
in the protected operator directory. The private run directory keeps
`result.json` (`0898fd42…`), the request and CLI journals, the guardian receipts
and the observation outputs.

## Persistent M1 items not run

See the [persistent M1 report](m3-lab02-persistent-m1-2026-11-18.md#after-the-step-3-rerun-07210736-utc).
Live-machine rediscovery and node revocation were not run. The installation,
users, projects, template and the Ready node identity are retained.
