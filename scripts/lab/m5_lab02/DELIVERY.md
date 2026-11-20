# M5 delivery and handoff payloads (G7)

Lab02 QGA payloads for [the M5 installed transition runbook](../../../docs/runbooks/m5-lab02-installed-transition.md)
(F.0, F.4, F.5, H.1, H.2, I.2, I.3, I.5, K.2, K.3 and the settlement rows). They
wrap two reviewed tools:

- `scripts/lab/checkpoint_transition_delivery.py`: runs one allowlisted
  node-agent command as a oneshot **in the node service unit itself** (same
  credentials and state binding), then restores the daemon; never touches the
  helper.
- `scripts/lab/checkpoint_transition_handoff.py`: the same-boot helper handoff
  A → B (freeze, no-KVM inventory, kill, unit and preflight replacement, start B).

Both import only the Python standard library, so each file is its whole
closure and runs as `python3 -I -B` from a sealed root `0400` copy. No script
directory, user site or environment variable is on its import path. The six
small helpers they share with `persistent_user_workflow.py` are copied
verbatim, and `test_m5_delivery_payloads.py` keeps the copies equal.
`ordinary_recovery_delivery.py` (a settlement path only, not used by these
payloads) still imports the two wrappers by name. Its closure is now those
three files.

Every payload is sent once through the UUID-pinned QGA runner, with the
`KEY=VALUE` lines of its header **prepended** (`compose`, then `send`). Each one:

1. checks every prepended value with a fixed pattern, and every value that its
   mode or command does not take must be absent. A failed check prints one
   `refused: <KEY> …` line and exits 2 before anything runs;
2. checks root, the hostname `agents-cloud-m0-02` and the SMBIOS UUID;
3. checks the sealed tool against `TOOL_SHA` (and the handoff config against
   `CONFIG_SHA`) right before it runs it;
4. refuses a rerun: an existing `WORK` (or any handoff run), an already sealed
   stage, or a second `MODE=recover` of the same `WORK`;
5. requires the go-ahead token of the step's M5-H6 decision in `GATE`.
   Settlement phases require `settle`, and recovery requires `recover`;
6. prints no secret. The ticket is never pinned, read or printed, and no
   config's contents are printed.

Exit codes: `0` done (for `deliver.sh`, only a pass: see below); `2` refused
before anything changed; anything else means stop, keep the run directory and
never resend. `3` is a tool exit of 2 remapped, or a seal that stopped after it
began. `4` (`deliver.sh` only) means the wrapper finished but the delivery is not
a pass: the CLI exited 0 without the node's typed receipt for this request, or a
recovery restored the daemon after a CLI that failed.

## Stable CLI (also used by the G14 chain driver)

### `delivery-stage.sh`: once per installation (F.0)

| Value | Form |
| --- | --- |
| `TOOL8` | first 8 hex of the delivery wrapper's pinned SHA-256 |
| `DAY` | `YYYYMMDD` of this staging (`DAY_D`; every later `deliver.sh` repeats it) |
| `WHAT` | `dir`: create root `0700` `/opt/agents-cloud-lab/m5-delivery-$TOOL8-$DAY`; `seal`: see below |
| `TOOL_SHA` | `seal` only: the full pin, starting with `TOOL8` |

Between `dir` and `seal`, upload `checkpoint_transition_delivery.py` into the
directory. `seal` refuses any other file. It makes the wrapper root `0400`,
checks its hash, runs `python3 -I -B <wrapper> --help`, and creates the empty
root `0700` `inputs/` and `runs/`. It prints `delivery_wrapper_imports_isolated`,
`node_unit_sha256=` (the `NODE_UNIT_SHA` for deliveries on helper A),
`node_main_exe=`, `node_main_exe_sha256=` and `node_dropins=[…]`, then
`delivery_stage_sealed`.

### `deliver.sh`: one delivery, or one recovery

Always: `TOOL8`, `DAY`, `TOOL_SHA`, `WORK` (a lowercase letter, then up to 39 of
`[a-z0-9-]`) and `MODE`.

`MODE=deliver` also takes `NODE_SHA` (64 hex, the installed node-agent release)
and `NODE_UNIT_SHA` (64 hex, the installed node unit), plus:

| `COMMAND` | Selectors | `GATE` |
| --- | --- | --- |
| `checkpoint-recovery-deliver` | `PHASE=resume-retirement`, `OPERATION`, `COMMAND_SHA` | `h6b` |
| `checkpoint-recovery-deliver` | `PHASE=resume-disposal`, `OPERATION`, `COMMAND_SHA` | `h6c` |
| `checkpoint-transition-evidence` | `INPUT=<name>.json`, uploaded into `<stage>/inputs/` before the send | `h6e` |
| `checkpoint-transition-accept` | `PREPARATION` (32 hex), `EVIDENCE_SHA` (64 hex) | `h6e` |
| `checkpoint-transition-resume` | `CHECKPOINT` (32 hex), `COMMAND_SHA` | `h6e` |
| `checkpoint-transition-deliver` | `PHASE=transition-collect`, `OPERATION`, `COMMAND_SHA` | `h6f` |
| `checkpoint-transition-deliver` | `PHASE=transition-cleanup`, `OPERATION`, `COMMAND_SHA` | `h6g` |
| `checkpoint-transition-deliver` | `PHASE=transition-observation`, `-ambiguous`, `-terminal`, `-disposal`, `-ambiguous-disposal` or `-predecessor-disposal`, `OPERATION`, `COMMAND_SHA` | `settle` |
| `ordinary-resume-recovery-deliver` | `OPERATION`, `COMMAND_SHA` | `settle` |

`OPERATION` is 32 hex and `COMMAND_SHA` is 64 hex: both come from G6's
`vmctl checkpoint command-hash`. For evidence, the payload makes the uploaded
input root `0600` (the wrapper requires it) and prints `input_sha256=`.

`MODE=recover` takes `GATE=recover` and nothing else. It runs the wrapper's
`--recover` on the retained `runs/$WORK` once. The wrapper never runs the CLI a
second time.

Output, in order:
- `delivery_config_sha256=`;
- `delivery_started_at=`, `delivery_finished_at=` and `delivery_wall_ms=`
  (wall time of the wrapper, which sets the I timing budget);
- the last 4 KiB of the wrapper's stderr;
- `receipt.json`, then `receipt_stage=`, `command_exit=` (the CLI's own exit
  status, or `unknown`), `command_result=` and `daemon_restored=`;
- `output.json`, the CLI's stdout (bounded to 64 KiB, with its SHA-256). It
  holds `evidence_sha256` at I.2 and `delivery_completed` otherwise;
- `error.txt`;
- `node_receipt=`: `typed` when `output.json` is one version-1 JSON object that
  answers exactly this request (`checkpoint-recovery-deliver`,
  `checkpoint-transition-deliver`, `ordinary-resume-recovery-deliver`: `phase`,
  `operation_id`, `command_sha256` equal to the request and
  `delivery_completed: true`; `checkpoint-transition-resume`: `checkpoint_id`,
  `command_sha256`, `delivery_completed: true`; `checkpoint-transition-accept`:
  `preparation.id` = `PREPARATION`, `execution_authorized: false`;
  `checkpoint-transition-evidence`: an `evidence` object, 64-hex
  `evidence_sha256` and `policy_sha256`, `execution_authorized: false`),
  otherwise `absent` or `mismatch: …`;
- `delivery_pass=`: `true` only with the receipt stage `restored`,
  `daemon_restored=true`, the CLI's exit `1`/`0`/`success` and
  `node_receipt=typed`;
- `systemctl show` of both units (with `NRestarts`);
- `tool_exit=`.

A pass is `tool_exit=0`, which `deliver.sh` prints only with
`delivery_pass=true`. A wrapper exit 0 without it becomes `tool_exit=4`.

The wrapper refuses, before it changes anything, a node daemon that systemd
restarted on its own since its last start (`NRestarts` ≠ 0). The start-limit
reset it runs before each start it issues (`reset-failed`; every delivery
starts the unit twice) therefore cannot hide a crash loop. A restored daemon
must still be the same running process 2 s after its exec, with `NRestarts=0`,
or the run stops at `daemon_start_intent` (`daemon_restored=false`). After
inspecting the journal, an explicit `systemctl restart` sets `NRestarts` back to
0. The wrapper never retries a start.

Files under `/opt/agents-cloud-lab/m5-delivery-$TOOL8-$DAY/runs/`:
`$WORK.delivery.json` (the 0600 wrapper config), `$WORK/` (the wrapper's
receipt, unit backup, CLI output and error), `$WORK.deliver.stdout|stderr`,
and `$WORK.recover` (the marker of a sent recovery).

### `handoff-stage.sh`: H.1

| Value | Form |
| --- | --- |
| `TOOL8`, `DAY` | as above, for `/opt/agents-cloud-lab/m5-handoff-$TOOL8-$DAY` |
| `WHAT` | `dir`, or `seal` (after uploading `checkpoint_transition_handoff.py`) |
| `TOOL_SHA` | `seal`: the tool's pin |
| `HELPER_A`, `HELPER_B` | `seal`: 64 hex each, distinct |
| `REL_T`, `DAY_T` | `seal`: release B's staging (`/opt/agents-cloud-lab/release-m3-$REL_T-$DAY_T/extracted/bin/node-agent`) |

`seal` refuses a node or helper drop-in, an installed node-agent that is not
`HELPER_A`, a release B binary that is not `HELPER_B`, and an existing
`/opt/agents-cloud-services/releases/$HELPER_B`. It writes:
- `target/` (both units, with only the A release path replaced, once each, and
  `preflight.json`, with only the node-agent artifact changed);
- `handoff.json`, root `0600`. It holds the 8 configs (`helper.json`,
  `node.json`, `preflight.json`, `smoke-profile.json`, `runtime-trust.json`,
  `network.json`, `server-ca.pem`, `node-ca.pem`; never the ticket), the
  installer journal's `complete.json`, both binaries, the boot ID and a 180 s
  deadline.

It then runs the tool's read-only `--validate-config`. It prints the config,
`target_node_unit_sha256=` (the `NODE_UNIT_SHA` for deliveries on helper B),
`handoff_config_sha256=` (`CONFIG_SHA`) and `handoff_stage_sealed`.

### `handoff-run.sh`: H.2

`TOOL8`, `DAY`, `TOOL_SHA`, `CONFIG_SHA`, `WORK`, and either `MODE=run GATE=h6d`
or `MODE=recover GATE=recover` (once, on the retained `runs/$WORK`).

`MODE=run` refuses if any run exists. It prints:
- `helper_cgroup_inode_before=` and `helper_cgroup_inode_after=`;
- `handoff_started_at=` and `handoff_wall_ms=`;
- the tool's stderr;
- the receipt and its `receipt_stage=`, `receipt_completed=`,
  `receipt_rollback_completed=`, `receipt_admission_reopened=`,
  `receipt_helper_killed=`, `receipt_fresh_target_qualification_required=`,
  `receipt_runtime_acceptance=` and `receipt_no_kvm_process_count=`;
- each unit's state and main executable;
- `node_unit_sha256=`, `helper_unit_sha256=` and `tool_exit=`.

## Tests

- `/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_delivery_payloads.py`
  takes about 15 s on the Mac (bash 3.2, Python 3.9). It covers value,
  token and selector refusals by name, the host-check order, hash-check before
  exec, that the wrappers use only the standard library, the parity of the
  copied helpers, `-I` runs that ignore planted modules, and the runbook pin rows.
- `scripts/lab/run_m5_delivery_systemd.sh <new evidence dir>` (Docker) builds
  the fake node-agent (`scripts/lab/testdata/m5_fake_node_agent`, revisions A
  and B). It runs `test_m5_delivery_systemd.py`, which sends these exact
  payloads against real systemd 257 (`debian:trixie`, the default) or 255
  (`M5_SYSTEMD_IMAGE=ubuntu:24.04`, lab02's major) in a disposable privileged
  container. The
  units are the installer's own output
  (`scripts/lab/testdata/m5_delivery_units`, kept equal by
  `TestM5DeliveryUnitGoldensAreInstallerOutput`). The run also covers the older
  real-systemd tests of the handoff and the ordinary recovery wrapper.
