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
