# Network cdc7: guest cycles passed, external clock proof rejected

The unchanged e6c21ba runtime bundle ran on fresh lab02 with candidate
`candidate-YtRcg9uJ`. The fourth launcher (QGA10164) exited 0. The owned report
`service-split-29de5b6cc6e2` records passed:true, cleanup_verified:true and two
network/checkpoint cycles in 938.051891 seconds. Its SHA256 is
`f50f4c11e164a10ea0e985ab18741342d17131c7fc793f7f1fa9fa77eaa5ee60`.
The separately fetched released-gate artifact SHA256 is
`e1e27de8c92f6aaedb7760ca9c6deeb27bc5bc471f950d34b7313405a5c572e3`.

The independent controller exited 1: `Clock bounds do not overlap`. Its initial
lab offset interval was[-0.0554227829,-0.0061938763]seconds; its terminal interval
was[-0.0038640499,0.0441637039]seconds. The intervals missed overlap by 2.329826 ms.
This identifies the failed proof condition, not the cause of clock movement.
The whole network acceptance remains failed, despite the guest-side result.
No acceptance.json was produced and no later validator has accepted this run.

The witness ended observation at sequence 1265. It is consumed and must not be
reset/reused as a fresh run. Preserve its journal and credential through the
appropriate terminal/archive procedure. The original guest report remains
unchanged; do not relabel it as failed to fit a retirement tool, or claim external
acceptance to fit a completed-run tool.

Root independently checked cleanup through QGA 13374: no Firecracker/jailer
processes, no launcher 10164, no account 61002, both temporary units not-found and
inactive with PID 0, and all exact owned installation/runtime/work paths absent.
Parent container IDs, running services, normalized firewall and both VM UUIDs
matched the pre-run baseline during and after execution. These observations are
separate from the guest report's cleanup claim.

[Curated receipt](evidence/network-cdc7-clock-rejection/result.json). Exact private
source artifacts remain under
`/Users/cristian/.local/share/agents-cloud-network-run-cdc7ad8a`:
`controller-attempt4/`, `launcher-attempt4/`, `post-run-evidence/`, and the three
parent baseline/observation files. The original controller did not save fetched
reports before validation; root subsequently fetched them read-only with the
reviewed QGA reader, preserving actual hashes and permissions.

## Controller correction for future runs

The new controller measures both clocks every 10 seconds while waiting for its
owned command. Each measurement batch is bounded to 5 seconds; records are limited
to 4096 entries of 1024 bytes. It selects the nearest complete measurement before
and after the held gate, requires the selected span to be at most 45 seconds,
checks wall/monotonic continuity and rechecks strict bracketing after combining
offset uncertainty. The existing overlap and 500 ms uncertainty limits remain;
there is no search for a more favorable pair or global fallback if the nearby
pair fails. Witness continuity, held coverage, operation binding and post-release
progress checks are unchanged.

Periodic observation failures are recorded and prevent acceptance without killing
the owned workload. Fetched lab/gate/sample artifacts are now preserved before
validation; accepted proofs bind the complete clock-window file digest and retain
the selected window. Historical validators without windows retain their original
whole-run checks. This change does not retroactively accept cdc7.

Focused validation: `python3 -m unittest test_checkpoint_network_clock_window
 test_checkpoint_network_witness_controller test_checkpoint_network_witness_observer`
from scripts/lab passed 18 tests. Cases cover nearby proof despite unrelated late
drift, no fallback for a bad nearby pair, missing/distant/overlapping batches,
clock jumps, widened uncertainty, combined-boundary refusal and evidence retention
after periodic clock failure. The workload/controller orchestration tests use
controlled process/clock doubles; a new live witnessed run remains required.
