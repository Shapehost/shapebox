# Network fixture upload failure and diagnostic correction

The two-cycle network attempt `service-split-8038f4bcbaad`, using source `d3d474c4915fe44214aec6bb5592b0d127b1ca42`, failed after 177.624906 seconds with `Network fixture authenticated upload failed`. It reached no checkpoint or public traffic proof. The original result remains unchanged at `~/.local/share/agents-cloud-network-final-d3d474c-xi4nl7_2/attempt2-result.json`, SHA256 `653fe44e2a2da7c6c99f2ef44c048177a4466559dfc104b04821a8ada8c5f2ef`.

Its bounded `final_cp_failure_summary` completed all seven sections before teardown: two running machines retained two compute/disk/reservation holds, and there were zero checkpoints. This verifies installed failed-run observation, not typed resource release or runtime acceptance. The companion local summary is `attempt2-evidence-summary.json` in the same evidence directory.

The original report has `cleanup_verified=false` solely because the released gate marker archive failed. Root's subsequent read-only cleanup inspection found owned paths/accounts/cgroups absent and parent containers, firewall and UUID unchanged. One parent service, `claude-sustained-34c378d3`, ended normally at 22:31:31 local according to systemd; no claim that every parent service remained identical is made. The original cleanup result is not retroactively rewritten.

## Source-confirmed dependency defect

`service_split_smoke.py` enabled `file_stream_relay` only for file-stream, browser-file-stream and checkpoint-file-IO modes. Network mode requires IO reliability, which explicitly excludes checkpoint-file-IO. Thus the generated network node configuration omitted the relay required for its first authenticated `file-upload`. The source path in `internal/httpapi/file_stream.go` returns `503 file_stream_unavailable` when the prepare discovery cannot reach the node relay. The subsequent credential `file-put` also requires `file_reconciliation`, which network mode did not enable.

The correction explicitly enables both dependencies for network mode while preserving other mode defaults. This is a concrete source defect. The original harness discarded CLI diagnostics, so the exact CLI exit/category from that attempt cannot be independently recovered from its result; it is not reported as an observed HTTP error.

## Bounded diagnostics and gate lifecycle

Each upload now records metadata before checking success: bounded CLI exit code, output byte counts, at most four JSON record IDs/phases/statuses, and a category selected only from exact source-defined CLI error strings. Arbitrary stderr, raw stdout, credentials, paths, transfer contents and command payloads are never copied into diagnostics. Timeouts and malformed responses produce fixed categories. The fixture limits recorded upload attempts to four.

The gate observer records whether its resume path was attempted. Missing released-marker evidence becomes explicit `not_reached` only for a failed run before a gate attempt. A successful run or any attempted gate still requires the actual released marker; existing unsafe/malformed markers remain archive failures. The witness acceptance validator is unchanged and still requires the exact archived gate proof.

## Validation boundary

- `python3 -m unittest discover -s scripts/lab -p 'test_checkpoint_network*.py'`: 53 tests passed, including upload diagnostics, dependency flags, strict gate archive behavior and existing witness acceptance tests.
- `python3 -m unittest discover -s scripts/lab -p 'test_checkpoint_gate_observer.py'`: 11 tests passed.
- Modified Python modules compile, and `git diff --check` passed.

No remote replay was performed for this correction. A fresh root-owned run must validate actual uploads, network traffic, gate evidence, checkpoint continuity and cleanup. The failed attempt is preserved; network acceptance remains open.

## Second failure and complete relay configuration

The reviewed `81aa065` delivery reached terminal failure in run `service-split-35b06833c1b9`. Root preserved `/Users/cristian/.local/share/agents-cloud-network-final-81aa065-1wjdttli/result-35b06833c1b9.json`, SHA256 `879ae56c88ca4b575845b6e34e9485b9d5c37d35350b7fbc4872dfece5758cd7`. The upload diagnostic reports exit 1, zero stdout bytes, 32 stderr bytes and `unclassified_cli_failure`. Raw stderr was intentionally not retained, so its exact message cannot be recovered from byte length. Cleanup verified true; the gate archive correctly reports `not_reached`.

Source inspection found the missing second dependency: the actual control-plane launch still enabled `--file-stream-relay` only for file-stream, browser-file-stream and checkpoint-file-I/O modes. The earlier fix enabled the node relay but omitted the CP broker. `fileStreamRequest` returns `404 not_found` before admission when that broker is nil. `APIError.Error()` plus the CLI newline would emit `API request rejected: not_found\n`, which is consistent with 32 bytes and zero admission JSON; this is source-supported inference, not observed raw error proof.

CP launch and node configuration now use one capability selector including network checkpoints. The regression evaluates the actual `Popen` argv expression without launching a process and verifies all four existing modes plus disabled mode against node flags. Both `not_found` and `forbidden` have exact sanitized categories; unknown 32-byte text remains unclassified.

The remaining upload chain was inspected: network mode retains node `file_reconciliation` for the small credential write; installer input serializes those node flags; the Linux rootfs builder enables `guest-file-stream.service` with `guest-agent --file-stream`; candidate templates select restricted network mode; the fixture logs the bootstrap owner into a private CLI session and passes that same state/project/machine into each transfer. Server admission checks the live session and project control membership, and transfers bind the initiating session. No source defect was found in these links. Build-time guest service configuration alone is insufficient: the network fixture now checks the actual guest service is active and its command contains `--file-stream` before upload, recording only a readiness boolean. A regression proves failed readiness prevents upload.

Root independently verified all owned service installation paths, node/helper units and Firecracker processes absent after teardown. Parent before/after containers, services, firewall and VM UUID matched for this run. This complete match applies to `35b06833c1b9`; the earlier run's normally ended unrelated service remains documented separately. No network acceptance or checkpoint success is claimed.

Local validation: 56 network tests, 11 gate-observer tests, Python compilation and whitespace checks passed. A new installed run requires review and coordinator launch; this change performs no retry.
