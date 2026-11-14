# Publication resume after controlled node OOM

This opt-in lab test interrupts a managed publication in the fixed `agents-cloud-m0-01` VM. It uses the fresh runtime and publication credential installer, the existing attributed [node memory-pressure primitive](node-memory-pressure.md), and the existing local publication reconstruction/cleanup fixture. It does not rewrite generated helper or node configuration.

The source increment is frozen at `aadbccf`. [Live acceptance](reports/m4-publication-memory-resume-2026-11-14.md) passed run `f3455a78c8b4`: attributed original-node OOM, same-publication completion, reconstruction and cleanup. This bounded local result remains separate from the other gates listed below.

## Preconditions and invocation

Use the authorized isolated VM, its protected local-storage fixture, disposable PostgreSQL schema, and the exact delivered source/binary manifest. Verify the node, guest and publication-observer binary hashes, pinned candidate and initrd, available resources, and current parent/VM-network baseline before starting. Existing fixed installation paths must be absent. The harness owns only the resources it creates.

The mode requires fresh runtime installation, paired snapshots and publication. Cancellation, import, worker-crash and guest-continuity pressure modes are excluded. The existing fixture supplies the isolated database configuration; do not put storage credentials or database passwords into the invocation or report.

Run from the delivered source directory. Set `LAB_BIN` to that delivery's verified binary directory; the module's historical default binary directory is not this run's provenance.

```sh
python3 - "$LAB_BIN" "$PINNED_CANDIDATE" "$PINNED_INITRD" <<'PYTHON'
import sys
from pathlib import Path
sys.path.insert(0, 'scripts/lab')
import service_split_smoke as smoke
binary_dir, candidate, initrd = sys.argv[1:]
smoke.BIN = Path(binary_dir)
sys.argv = ['service_split_smoke.py', '--runtime-install-policy',
            '--linux-product-candidate', candidate, '--paired-snapshots',
            '--snapshot-initrd', initrd, '--snapshot-publication',
            '--publication-memory-pressure']
smoke.main()
PYTHON
```

`PINNED_CANDIDATE` and `PINNED_INITRD` must refer to the verified artifacts for this run. The ordinary fresh installer provides the reserved node identity, runtime trust/capacity and fixed systemd publication credential pair. The experimental node limit remains 256 MiB with zero swap throughout the test.

## Interruption and recovery proof

1. Observe the exact nonzero source chunk at its known remote key while the publication manifest remains absent. Capture the node PID/start time, original cgroup identity, helper/gateway identities and installed configuration/credential metadata.
2. Open the original node pidfd, freeze that process and recheck the remote chunk/no-manifest boundary. Require the durable journal's exact command and prepared receipt, with no result. The control plane must still report the same pending publication, retain remote/staging/source holds, and reject source snapshot deletion with 409.
3. Pass the frozen PID/start time/cgroup identity into the pressure primitive. A mismatch must fail before supervisor allocation. The primitive retains its fixed host, executable, credentials, membership, policy and headroom guards; its supervisor and pressure child have independent bounds.
4. Require exactly one OOM-kill increment from the identified original cgroup event descriptor, original node pidfd exit, and cursor-bounded kernel records identifying the memory-cgroup constraint, exact victim PID/UID and both memory-cgroup paths. Replacement-group counters, generic OOM logs or a SIGKILL substitute are insufficient. Terminate and reap the pressure child before continuing.
5. Require one automatic node restart, unchanged enrolled identity, advancing heartbeat, unchanged helper/gateway identities and configuration, and effective replacement memory limits. The immutable publication command and prepared receipt must remain identical.
6. Await the same publication's released state. Require durable result, control-plane completion, helper-release receipt and final acknowledgment in the node journal. Their manifest decision must agree. Cross-check the control plane's saved manifest and command, released source/staging holds and retained remote charge.
7. Complete the existing paired-snapshot workflow: delete the owned local source, reconstruct and hash-verify the pair from stored objects, then dispose of only the fixture's recorded exact object keys. Record absence verification and the fixture's remote-charge release. No bucket listing or broad-prefix deletion is part of acceptance.
8. Require final installer replay to preserve the node process observed immediately before replay. Paired admission deliberately pauses/restarts the node earlier; that is recorded separately from replay behavior. Verify unchanged generated configuration and credential ownership metadata, owned cleanup, source hashes and parent/VM-network preservation.

The interruption callback's `completed` flag means the replacement is ready; publication recovery is only established by its later `recovery_completed` result and the terminal/accounting checks. Overall success also requires reconstruction, cleanup and preservation evidence.

Both the supervisor and outer callback resume the exact surviving pidfd on failure. The outer callback closes it even if resume fails. Missed boundaries, attribution gaps, changed identities, missing terminal receipts or cleanup failures remain failed/inconclusive attempts; later success cannot retroactively qualify them.

## Scope

The experiment deliberately uses SIGSTOP and an OOM-protected, bounded stress child to select the node as the victim. It proves only the observed publication-resume behavior under those conditions. It does not measure natural worker allocation, justify production memory sizing, qualify cancellation/drain or import recovery, establish independent/off-host durability, enable compressed-v2 admission, or close the original M0–M7 exit gates.
