# Completed network witness run rotation

This v2 local preparation and endpoint driver supports the transition after a
successful two-cycle run to a fresh 100-cycle witness identity. It does not change
PR145's zero-sequence transition or rollback rules. The existing 5ad run remains
untouched until its separately observed terminal acceptance. No endpoint action
has been performed by this implementation.

The complete controller acceptance must pin the exact lab report. The terminal
adapter requires completed managed cleanup, exact final VMM exit, zero retained
holds, artifact removal, matching final machine/current operation, node/generation,
network rebind identity and same-RAM client boot/PID/start ticks. The cleanup
receipt must bind that machine and include its last checkpoint. This derives
termination of the guest client from termination of its containing VMM; it does
not invent an application exit code or independently authenticate CP signatures.
The report does not retain the last manifest hash separately, so this adapter
relies on the independently accepted full harness report and its typed cleanup
checks; it is not a standalone cryptographic runtime-exit verifier.

New controllers persist `terminal-client.json` only after successful cleanup and
include its hash in acceptance. For the already staged a0 controller, the local
preparer derives the same receipt from its unchanged final acceptance/report.
A quiet endpoint sequence or a terminated SSH wrapper is never sufficient.

Prepare locally, using private retained deployment and controller evidence:

```sh
python3 scripts/lab/prepare_network_endpoint_rotation.py \
  --prior-package /absolute/prior-private-package \
  --deployment-baseline /absolute/original-endpoint-baseline.json \
  --controller-directory /absolute/completed-controller-directory \
  --output /absolute/new-private-rotation-package
```

The preparer generates a fresh run/key, pins the current unit/key/binary paths and
terminal evidence, and copies the driver plus dependencies. It preserves input
artifacts. The original endpoint baseline supplies the independently verified
machine ID. Credentials remain in private files, never in output or Git. The
rotation intentionally keeps the exact deployed endpoint binary; upgrading it
requires a separate reviewed operation. Every new endpoint retains the existing
200,000-exchange bound and all existing service restrictions.

After independent controller review and protected transfer, root may invoke the
package's driver on the exact endpoint with the emitted plan SHA256:

```sh
python3 /root/private-package/network_endpoint_rotation.py inspect \
  --package /root/private-package --plan-sha256 EXACT_SHA \
  --baseline /root/private-inspection.json
python3 /root/private-package/network_endpoint_rotation.py apply \
  --package /root/private-package --plan-sha256 EXACT_SHA \
  --baseline /root/private-inspection.json
```

Both commands share the existing transition lock. Apply validates all evidence
again, including the consumed journal HMAC and original lock inode. It creates a
unique durable intent before stopping the service; any sequence/state change
between inspection and stop refuses. The complete consumed state directory is
renamed on the same filesystem, preserving state and lock inodes. Original key,
binary, unit and terminal evidence are preserved. A fresh key/state and unit are
installed; bounded observation requires the new exact run at sequence zero.
Unknown entries, changed files, unexpected service identity or pins refuse.

There is deliberately no v2 automatic retry or rollback command. Interrupted
archive/configuration/start keeps its phase and both histories for explicit
operator reconciliation. Do not run the v1 rollback on a v2 consumed-run archive.
A future reviewed rollback must first prove the new run remains unconsumed; it
must never reset either journal. No service restart is issued while waiting for
startup observation.

Local validation covers terminal refusal paths, an actual Go server journal HMAC
oracle, private preparation, and existing controller contracts. Linux-root
filesystem tests additionally cover consumed inode-preserving archive, changed
state refusal, interruption after archive, uncertain start, and unknown entries.
Those tests require a separate isolated run; no live rotation claim follows from
a local test. The oracle uses a public test-only key of 64 `d` characters and was
produced by `tools/rotation-journal-fixture`, which performs only a disposable
in-process HTTP request.

## Exact-source verification

Source `c3d0da173a8bc72b19051a95755e63c4b6ff0c9e` received separate source
review with no remaining blockers. The focused local regression command
`PYTHONPATH=scripts/lab python3 -m unittest scripts/lab/test_network_endpoint_transition.py scripts/lab/test_network_endpoint_rotation.py scripts/lab/test_checkpoint_network_witness_controller.py scripts/lab/test_checkpoint_network_cycle_count.py`
passed21 executed tests;10 Linux-root tests were explicitly skipped locally.
Root then ran all9 new rotation tests under isolated Linux root, including all4
filesystem cases: PASS in0.020 seconds. Existing containers were preserved and
the owned test container removed. [Evidence index](../reports/evidence/network-completed-rotation/index.json)
binds the exact source-file hashes, result and log. Python compilation and
`git diff --check` passed.

The first isolated runner omitted the preparer module: its4 filesystem tests
passed but the full run failed on that packaging omission. That initial failure
is retained privately as `agents-cloud-endpoint-rotation-c3d0da1-4ubp5yb2`; it is
not relabeled a passing run. The corrected runner used unchanged source, with
final evidence `agents-cloud-endpoint-rotation-c3d0da1-px1xmqqq`. No live witness
rotation, private production package generation or network acceptance occurred.

## Completed run from the failed-run recovery deployment

The `fresh_after_failed_witness_archive` plan created by PR202 is a distinct
schema. It must not be relabeled as an older deployment package or supplied
invented binary/credential fields. The focused preparer adapter accepts it only
with the actual protected exported archive directory, complete fresh `active`
phase, deployment verification and reviewed implementation manifest.

Use the existing preparer with `--prior-package /private/archive/fresh` and these
additional inputs:

- `--failed-archive /private/archive`: original `phase.json`, `plan.json`,
  `baseline.json`, `old.service`, `failed-report.json`, `terminal.json` and
  `endpoint.json`; the `fresh` child must contain the actual `plan.json`,
  `new.service` and `phase.json`. Export metadata unchanged; no original or new
  credential contents are needed by this adapter.
- `--deployment-verification /private/fresh-verified-result.json`: root's actual
  post-activation receipt, observed sequence-zero state, exact binary/process
  identity and preserved-archive assertion. This is historical activation
  evidence, not an assertion that the now-completed run remains at sequence zero.
- `--deployment-source-manifest /private/fresh-source.json`: object containing
  `source_commit=f6c5556e8e85e5aad477861cd894cae6632af200` and
  `implementation_sha256`, the exact six deployed Python filename/hash pairs
  pinned in `completed_rotation_fresh_adapter.SOURCE_PINS`. Root must verify and
  export the actual deployed source hashes; copying the expected constants alone
  does not establish execution provenance.

The existing `--controller-directory`, `--deployment-baseline` and new
`--output` arguments remain required. The controller must establish actual
successful two-cycle acceptance and typed terminal cleanup for the same fresh
run. Only after those checks and every archive/source/machine/unit/binary binding
pass does preparation generate the next run/key. All paths are absolute;
metadata remains protected. Existing v1/v2 preparation remains supported, with
prior path/pin/unit validation moved before randomness as well.

These are protected operator-exported observations, not remote attestation.
The rotation driver still independently checks live machine, unit, credential,
journal HMAC and lock identity before mutation. Keep all original exported
inputs for review alongside the next package. This adapter changes no running
controller or witness and grants no two-cycle or 100-cycle acceptance.

Validation: two focused adapter tests pass, including thirteen refusal variants
for incomplete cycles/failed reports, wrong run, wrong phase, missing inputs,
foreign archive/machine/source/unit/binary and changed verification. Every refusal
asserts that no next identity or key was generated. Existing rotation tests pass
six native cases; four Linux-root filesystem cases are explicitly skipped on
this Mac. Synthetic tests use fixed test identities and credentials only.

After genuine two-cycle completion and separately reviewed successful rotation,
use matching launcher/controller `--cycles 100` with budgets: fixture37800s,
launcher39600s, controller40200s, sampler40320s. Use a different fresh run/key and
new immutable configuration, controller output and launcher state directories.
Both managed and network cycle lists must contain exactly100 completed cycles,
with final typed cleanup and independently accepted witness gate/clock evidence.
Never reuse the two-cycle run or its launch intent.
