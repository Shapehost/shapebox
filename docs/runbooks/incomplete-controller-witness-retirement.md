# Retire the incomplete 7d0 controller run

This reviewed profile preserves the original guest success and cleanup, while
recording `controller_outcome: incomplete_no_final_receipt` and
`external_acceptance_completed: false`. The recovered coverage diagnostic is a
separate retained artifact. It is not an original controller failure receipt.
The original interruption cause remains unknown. This procedure does not grant
external acceptance or authorize another workload before the separate gates.

## Reviewed source and immutable inputs

Deliver a pinned revision and SHA256 manifest containing these sixteen files
from `scripts/lab` into a new protected directory:

```
activate_fresh_failed_witness.py
archive_failed_network_witness.py
checkpoint_network_terminal.py
network_endpoint_rotation.py
network_endpoint_transition.py
plan_failed_network_witness_retirement.py
plan_network741_witness_retirement.py
plan_network_cdc7_retirement.py
collect_network741_terminal.py
collect_network_cdc7_terminal.py
retire_unaccepted_network_witness.py
network_cdc7_retirement_pins.json
network_incomplete_profile.py
network_incomplete_profiles.json
collect_incomplete_witness.py
incomplete_witness_host.py
```

The source-owned registry accepts only profile `7d0`. It pins sixteen original
artifacts, six missing receipt paths, the original lab UUID/boot, local PID7870,
QGA13679, guest report, endpoint unit and cdc7 predecessor archive bytes. There
is no caller-supplied profile path. Do not modify original evidence permissions
or create missing results. Original owner-readable0644 files are allowed only
under protected directories; staged copies require0400/0600. Every file remains
regular, single-link, owner-owned and exactly size/hash bound.

## Fresh local and guest observations

On the original Mac, create a new0700 parent and run from the reviewed source:

```sh
python3 /ABS/REVIEWED/collect_incomplete_witness.py operator --profile 7d0 \
  --output /ABS/PROTECTED/NEW-operator-package
```

This reads all originals and checks all missing outputs twice. Two bounded full
process inventories must show the original PID absent and no matching run,
controller, launcher or sampler. A reused PID refuses because the original
start identity was not saved. Only the collector's exact PID is exempt. No
parent or child command gets that exemption. The output contains sixteen
artifact copies and `operator-terminal.json`; it does not alter originals.

Deliver those copies and the operator receipt to a new root-owned0700 lab02
directory. Within five minutes, on the exact original boot, collect as root:

```sh
python3 /ABS/REVIEWED/collect_incomplete_witness.py guest --profile 7d0 \
  --artifacts /ABS/PACKAGE/artifacts \
  --operator-terminal /ABS/PACKAGE/operator-terminal.json \
  --output /ABS/PROTECTED/NEW-terminal.json \
  --observation-output /ABS/PROTECTED/NEW-absence-details.json
```

The shared observer verifies exact machine/boot, typed guest cleanup, absent
owned lineages, service identities, cgroups, netns, paths and inactive units.
This writes exclusive evidence only. Refresh both local and guest observations
before archive, preparation and activation; stale evidence refuses each stage.

## Endpoint observation and archive

Independently collect the existing endpoint observation schema with scope
`unaccepted_endpoint_readonly_observation`. Verify the exact machine, service
PID/start, current reviewed unit/binary, owner lock and HMAC-authenticated journal.
Use current sequence at least1262 and fresh observations; do not substitute an
old sequence or print credentials. The driver compares the supplied state
before and after stop. Review the preserved cdc7 archive and fresh activation
chain read-only first: the seven exported predecessor files must match the
profile, and live authenticated state/credential bindings must remain intact.

On protected copies, prepare a reviewable plan:

```sh
python3 /ABS/REVIEWED/network_incomplete_profile.py \
  --report /ABS/PACKAGE/artifacts/report.json \
  --terminal-evidence /ABS/PROTECTED/terminal.json \
  --endpoint-observation /ABS/PROTECTED/endpoint.json \
  --output /ABS/PROTECTED/NEW-plan.json
```

After source and concrete evidence review, the endpoint root operator runs:

```sh
python3 /ABS/REVIEWED/retire_unaccepted_network_witness.py archive --profile 7d0 \
  --report /ABS/PACKAGE/artifacts/report.json \
  --terminal-evidence /ABS/PROTECTED/terminal.json \
  --endpoint-observation /ABS/PROTECTED/endpoint.json \
  --expected-machine-id EXACT_MACHINE_ID
```

The shared lock, service stop, authenticated journal, same-filesystem archive,
key preservation and fsynced receipts remain unchanged. Existing cdc7 defaults
and frozen historical outcomes are preserved. Unexpected transition entries,
changed predecessor bytes or partial operations refuse; do not blindly retry.

## Fresh identity and subsequent acceptance

With refreshed local/guest terminal evidence, call the same driver with
`prepare --profile 7d0 --terminal-evidence ABS --expected-machine-id ID`.
Review the resulting new run ID and unit SHA, then call
`activate --profile 7d0 --terminal-evidence ABS --expected-machine-id ID
--expected-new-run-id RUN --expected-new-unit-sha256 SHA` with refreshed evidence.
Activation requires authenticated sequence zero and retains the original
incomplete outcome. Only then can the separately reviewed two-cycle run begin.

After actual two-cycle controller acceptance, the existing completed rotation
wrapper accepts `--failed-witness-profile 7d0 --reviewed-source-commit SHA` plus
its existing archive, source-manifest, activation-verification and controller
inputs. Include all sixteen files above in that source manifest; deliver the
wrapper `prepare_network_endpoint_rotation.py` and
`completed_rotation_fresh_adapter.py` too. The adapter verifies the profile hash
and outcomes and still requires the new controller's actual acceptance before
creating a further identity for the100-cycle gate.

## Source validation

Focused tests cover malformed process listings, foreign controller/sampler,
reused PID, exact self-only exclusion, immutable profile selection, original
versus staged permissions, missing-result preservation, stale or foreign
observations, shared preparation/activation and the next actual acceptance gate.
Actual retained sixteen-file and seven-predecessor bundles were validated locally
without mocked parsing or pins. A real read-only operator collection succeeded.
These checks do not constitute remote archive, activation or run acceptance.

Validation command: `PYTHONPATH=scripts/lab python3 -m unittest
 test_incomplete_witness_profile test_network_cdc7_retirement
 test_plan_failed_network_witness_retirement test_archive_failed_network_witness
 test_activate_fresh_failed_witness test_network741_witness_profile
 test_completed_rotation_fresh_adapter test_network_endpoint_rotation -q`:
79 tests passed, four Linux filesystem tests skipped on macOS. The root agent
ran those four successfully in an isolated read-only, network-disabled Linux
container. `test_cdc7_legacy_history` separately passed. Python compilation and
`git diff --check` passed. Final real operator receipt SHA256 was
`50c0819b7a109733949d2cc195aad09420bfcd41c539e0a552b392ba028daa35`;
refresh it for any live stage because the five-minute freshness rule applies.
