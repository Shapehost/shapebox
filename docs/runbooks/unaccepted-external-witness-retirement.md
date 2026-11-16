# Retire a cleaned-up but externally unaccepted witness

This source path is pinned only to cdc7 and report `service-split-29de5b6cc6e2`.
The guest two-cycle report passed and verified cleanup. The original external
controller failed clock validation. Those original bytes and outcomes remain
unchanged. Archival never retroactively grants acceptance.

`plan_network_cdc7_retirement.py` uses scope
`unaccepted_external_witness_retirement`, explicitly recording
`guest_report_passed:true`, `cleanup_verified:true`, and
`external_acceptance_completed:false`. It does not use the old failed-guest
profiles or manufacture an acceptance document. The shared typed cleanup
validator checks the same final VMM/delete/checkpoint bindings; the existing
completed-rotation wrapper still separately requires actual acceptance.

## Source delivery and original artifacts

Review and pin the exact source revision and SHA256 inventory before delivery.
Required modules are `plan_network_cdc7_retirement.py`,
`network_cdc7_retirement_pins.json`, `collect_network_cdc7_terminal.py`,
`collect_network741_terminal.py`, `retire_unaccepted_network_witness.py`,
`plan_network741_witness_retirement.py`,
`plan_failed_network_witness_retirement.py`, `checkpoint_network_terminal.py`,
`activate_fresh_failed_witness.py`, `archive_failed_network_witness.py`,
`network_endpoint_rotation.py`, and `network_endpoint_transition.py`.
Use a new protected root-owned delivery directory and retain its inventory.
No new endpoint binary is needed. Original runtime bundle remains unchanged.

Copy the exact ten artifacts named in `network_cdc7_retirement_pins.json` into a
new root-owned0700 directory, with regular single-link0400/0600 files. Names are
`report.json`, `gate.json`, `failure.json`, `launcher-terminal.json`,
`launcher-handle.json`, `clocks-before.json`, `clocks-after.json`,
`run-stdout.log`, `run-stderr.log`, and `witness-samples.jsonl`.
The collector rejects missing/extra files (including any acceptance artifact),
symlinks, altered hashes or ambiguous original outcomes. Copy only; preserve
original operator/controller directories. Launcher terminal exit0 is retained
historical evidence bound to its exact VM handle, not a newly invented QGA exit.

## Fresh read-only guest observation

On the exact original lab02 boot, run the reviewed collector as root:

```sh
python3 /ABS/REVIEWED/collect_network_cdc7_terminal.py \
  --artifacts /ABS/ORIGINAL-ARTIFACT-COPIES \
  --output /ABS/NEW-terminal.json \
  --observation-output /ABS/NEW-observation.json
```

It requires exact hostname/SMBIOS UUID and boot, QGA10164 PID absence, every
original and resumed VMM/helper lineage absent, no relevant runtime/service UID
or versioned executable, absent owned cgroups/netns, absent service61002 account
and fixed installation/work paths, and both units not-found/inactive/PID0.
It writes only exclusive evidence files. It does not query SQL, stop services,
reboot, change metadata or touch retained lab01. It refuses changed boots even
if the old QGA handle has been forgotten. Keep both output files and hashes.

## Endpoint observation, review and archival

Independently verify the exact endpoint machine, current cdc7 service PID/start
ticks, reviewed unit/binary, HMAC-authenticated journal and owner.lock binding.
Supply the existing endpoint observation schema with scope
`unaccepted_endpoint_readonly_observation`. Sequence must be at least1265,
never the earlier guest sample1091. Use fresh observations (existing five-minute
freshness policy); current live state must equal that exact supplied journal and
sequence before and after service stop. Never print or export credential contents.

Prepare the plan locally with protected report/terminal/endpoint files:

```sh
python3 /ABS/REVIEWED/plan_network_cdc7_retirement.py \
  --report /ABS/report.json --terminal-evidence /ABS/terminal.json \
  --endpoint-observation /ABS/endpoint.json --output /ABS/new-plan.json
```

The plan does not authorize mutation. After source and concrete evidence review,
the root operator can invoke the reviewed endpoint driver:

```sh
python3 /ABS/REVIEWED/retire_unaccepted_network_witness.py archive \
  --report /ABS/report.json --terminal-evidence /ABS/terminal.json \
  --endpoint-observation /ABS/endpoint.json --expected-machine-id EXACT_MACHINE_ID
```

The driver reuses the existing transition lock, exact service stop, authenticated
journal lock, same-filesystem rename, key preservation and fsynced phase mechanics.
It verifies the preserved e604→741→cdc7 historical deployment chain, without
claiming fresh741 containment. It writes under `unaccepted-cdc7...`, stores
`guest-report.json`, and retains distinct outcome fields in archive/active phases.
Interrupted actions are not retried or rolled back automatically.

## Separate preparation, activation and later completed rotation

Refresh the same-boot collector and review the new terminal evidence before each
stage. `prepare` takes `--terminal-evidence` and `--expected-machine-id`; it creates
a new random identity/key only after archive verification. Review its exact new
unit and run ID, then call `activate` with the same arguments plus
`--expected-new-run-id` and `--expected-new-unit-sha256`. Activation starts once,
requires authenticated sequence0, and preserves the original unaccepted outcome.

A later successful run can use `prepare_network_endpoint_rotation.py` with
`--failed-witness-profile cdc7`, `--reviewed-source-commit`, archive/source/activation
verification inputs and its own completed controller directory. The adapter
requires the new run's actual acceptance before generating a further identity;
it does not convert cdc7 into a completed run. Its source manifest contains all
`SOURCE_PINS` names plus the741 profile/collector, cdc7 profile/collector/driver and pins JSON, hashing the
reviewed current bytes. No live collection, archive or rotation is credited by
source tests.

## Source validation

`PYTHONPATH=scripts/lab python3 -m unittest test_network_cdc7_retirement test_plan_failed_network_witness_retirement test_archive_failed_network_witness test_activate_fresh_failed_witness test_network741_witness_profile test_completed_rotation_fresh_adapter test_network_endpoint_rotation -q`
ran69 tests successfully, with four existing Linux-only cases skipped on macOS.
Nine focused cdc7 tests cover original artifact ambiguity, each absent-resource
requirement, stale/foreign observation, sequence1264 rejection, typed cleanup,
scoped archive/activation and subsequent actual acceptance requirements. Python
compilation and `git diff --check` passed. The shared cleanup validator also passed
against the actual original pinned cdc7 report locally; this is a read of retained
bytes, not a fresh host observation or external acceptance.


## Exact empty stderr artifact correction

The first installed collector attempt (QGA13491) refused before collection because
the original pinned `run-stderr.log` is zero bytes and the general private-input
reader requires nonempty input. The original delivery and failure remain retained.
Only `run-stderr.log` paired with the exact SHA256 of empty bytes now uses an
empty-file reader. It still requires absolute path, no symlink, regular file,
owner identity,0400/0600 mode, one link, size zero and stable before/after metadata.
Report, launcher terminal and all other inputs retain the nonempty reader.

Ten focused cdc7 tests passed, including empty-log acceptance and wrong pin,
mode, hardlink, symlink, nonempty replacement, directory and foreign owner
refusals. The actual ten-file protected operator bundle was read locally without
mocking protections: all pinned hashes and typed guest cleanup passed, including
zero-byte stderr. No fresh host observation or rerun is credited by that check.


## Preserved legacy transition directories

The first archive invocation safely refused before service stop or creation of
its transition directory because the guard recognized only the two failed-run
archives. The endpoint also legitimately retains initial deployment
`5ad656aafa6c8b5a0960ae1d41f24a7a` (active historical receipt) and earlier attempt
`68a7787ae9a77155f9b1de5a9e41810f` (rolled-back receipt). The original invocation
remains failed; its endpoint observation confirmed unchanged active service and
sequence1265 journal after refusal.

The scoped reader now verifies exact SHA256 pins for eight historical files,
terminal phases, plan/run/machine bindings, old unit hashes and matching baseline
state. It uses the original zero-sequence reader only for that exact legacy
max100000 state; current consumed journals retain their HMAC checks. Original
state and lock identities are checked, including linkage from the initial active
receipt to the later consumed e604 archive. Both existing failed-chain validators
remain required. Unknown directories, extra entries, nonterminal receipts,
symlinks and altered state or lineage refuse before service stop. The same legacy
verification remains required during later prepare/activate archive checks.

Before another mutation attempt, the operator can instantiate the reviewed
`UnacceptedHost` on the endpoint and call
`host.no_pending_transition(host.path(TRANSITIONS))` read-only. This generates no
identity, writes no intent and does not stop a service. Only after that check and
review should fresh guest terminal and endpoint observations be collected.

Local validation: eleven focused tests passed, including the exact four-directory
shape and negative cases. All eight actual protected historical exports passed
hash and semantic validation; exported original-state inode/lock/journal metadata
matched the historical baseline. That is retained-byte validation, not live
endpoint verification or archive success.
