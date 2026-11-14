# Publication cancellation after controlled node OOM

This lab-only increment tests cancellation and drainage after an attributed OOM of the installed node. Source `178f206` passed [live acceptance](reports/m4-publication-memory-cancellation-2026-11-14.md) as run `2c5e2cd4644e`: cancellation requested while frozen, exact-node OOM, recovery/drain and exact-key cleanup. This does not qualify interruption after draining had already begun. The separate [resume procedure](publication-memory-pressure.md) does not qualify this cancellation path.

## Explicit verified-binary invocation

Use only the authorized isolated VM and a fresh installer-owned runtime/publication configuration. Before starting, compare the delivered source and every executable against the recorded manifests, verify the pinned candidate/initrd, and record parent/VM-network state. The run requires protected local storage configuration and the existing disposable test database. Do not print credentials.

The module's historical `BIN` default is not delivery evidence. Set the binary directory explicitly in the runner below, to the directory whose hashes were verified for this attempt. Set the four environment variables to absolute paths; they are artifact locations, not credentials. Keep the database configuration in its established protected environment.

```sh
python3 - <<'PY'
import os
from pathlib import Path
import sys

source = Path(os.environ['LAB_SOURCE_DIR'])
binaries = Path(os.environ['LAB_VERIFIED_BIN'])
candidate = Path(os.environ['PINNED_CANDIDATE'])
initrd = Path(os.environ['PINNED_INITRD'])
assert all(p.is_absolute() for p in (source, binaries, candidate, initrd))
assert all((binaries / name).is_file() for name in (
    'control-plane', 'vmctl', 'node-agent', 'guest-agent',
    'lab-publication-observe', 'lab-publication-cancel-cleanup'))
sys.path.insert(0, str(source / 'scripts/lab'))
import service_split_smoke as fixture
fixture.BIN = binaries
sys.argv = ['service_split_smoke',
    '--runtime-install-policy',
    '--linux-product-candidate', str(candidate),
    '--paired-snapshots', '--snapshot-initrd', str(initrd),
    '--snapshot-publication', '--publication-memory-cancel']
fixture.main()
PY
```

The runner selects paths; it does not perform the prior hash verification. The harness records observer and cancellation-cleanup executable hashes in addition to the ordinary binaries. The mode excludes OOM resume, guest-continuity pressure, historical worker crash/cancellation, managed import and configuration-mutating fixtures. No generated helper/node configuration is rewritten.

## Required evidence

The callback first observes an exact uploaded nonzero chunk with the manifest absent. It captures the original node PID/start ticks/cgroup, opens its pidfd, suspends that process and rechecks the remote boundary. The durable raw-v1 journal must contain the exact prepared command and no result or success completion. A missed boundary fails before pressure.

While the same node remains frozen, issue a cancellation and replay the same request key. Require the same cancellation operation, `canceling` state and retained remote, staging and source holds. Source deletion must still return 409. Pass the original PID/start/cgroup identity to the pressure primitive; changed identity must fail before allocation.

The [pressure primitive](node-memory-pressure.md) must prove original-cgroup counter identity and exactly one OOM kill, matching kernel memory-cgroup/victim records, old pidfd exit, and bounded pressure-child cleanup. The node's installed limit and zero-swap policy remain unchanged. Independent supervisor and outer callback cleanup resume the exact surviving pidfd on failure; neither a SIGKILL substitute nor a manual service start qualifies success.

After one automatic restart, require unchanged enrolled identity/configuration, advancing heartbeat and preserved helper/gateway identities. Process death alone is not drainage. Await actual local drain and helper/control-plane release acknowledgments for the same immutable command, prepared receipt and cancellation operation.

The terminal node journal must contain cancellation, local `drained=true`, drain completion, canceled helper release and final cancellation release. It must contain no publication result or verified-success completion/release path for this selected cancel-first case. The canceled decision binds the original publication, operation and command hash, with no verified manifest. Request, drain and release timestamps must be ordered at nanosecond precision; both completion records retain exactly the same drain time. Compare the entire cancellation object and exact timestamps with the persisted control-plane record, and require its verified-success fields to remain absent.

At `canceled_dispatched`, the source reference and staging reservation may be released only after those receipts. The original operation is canceled and its cancellation operation succeeds. Remote charge and `remote_cleanup_required` remain retained. Terminal cancellation replay must preserve the same identity.

Before allowing local source deletion, fully hash the sealed source pair and create the exclusive private known-key cleanup record. Fsync both the record and its protected containing directory. Directory identity changes or any sync failure prevent callback success. The key plan is raw-v1-specific and includes the observed nonzero chunk; it is not a bucket listing or a broad-prefix deletion request.

After owned local deletion, the existing cancellation cleanup tool removes only the recorded exact keys and verifies absence. Only then may the disposable fixture release its remote charge. Record the actual object count and cleanup evidence. Cancellation cleanup makes **no remote reconstruction claim**. Final installer replay must preserve the process captured immediately before replay, and all owned cleanup, source/configuration and parent/VM-network checks must pass.

## Limits

This is forced SIGSTOP plus an OOM-protected bounded stress-child experiment, not natural worker allocation or production memory sizing. It qualifies only the observed cancel-first drainage path. OOM resume, import interruption, other cancellation races, independent/off-host storage, compressed-v2 readiness and original milestone gates require their own evidence. Retain failed or inconclusive attempts separately; a later pass cannot replace them.
