# Typed guest-file history in forwarding drain

Latest status: **actual scoped forwarding rollback passed** after PR #189 merged.
The original network run remains failed; its work/schema/runtime/installation and
consumed witness state remain retained pending separately owned cleanup.

The failed network run `service-split-e604b665fb5a` retained its installation after
`Scoped reboot fixture command failed: vmctl`. Root's read-only inspection found
one guest-files intent/result under fleet owner `8ed28ad140826141b6b834c53aa9e260`.
The file ID is `6ef97f642506da29d210ce4a86b4ace6`; its result is completed and the
owner has a stopped observation with cleanup verified. This unsupported journal
is a confirmed independent blocker, not proof that it is the sole cleanup issue.
The original failure and retained root/witness state remain unchanged.

The old forwarding walker recognizes guest-exec intents but falls through to
ErrRecoveryRequired for every guest-files intent. The correction verifies the
entire fixed guest-files directory before skipping that subtree. It does not
ignore files merely because their names end in a familiar suffix.

The verifier is read-only and bounded to1024 file identities/3072 entries. Every
entry must be a root-owned mode0600 single-link regular file with a fixed
intent/result/expired name; directory ownership/mode, symlinks, hardlinks,
unknown names/fields, nested directories and oversized JSON fail closed. Every
result/tombstone must have a matching typed intent. Missing, unknown or rejected
non-expiry outcomes remain blocked.

Completed results require matching version/file ID/command hash, bounded size,
valid content hash, no error and internally ordered nonzero guest timestamps.
When get payload bytes are present, their exact size/hash must match; empty
content must use the empty-content hash. Put receipts intentionally omit payload
bytes. The historical intent records only the command hash, so this verifier does
not invent an action/path/body or claim to reconstruct the original file command.
Completed receipts were validated against that command by the live file manager.

Exact expired tombstones additionally require the original host intent start,
retention boundary, elapsed retention and absent payload/content fields. A retained
result beside a tombstone must still be independently valid. Expiry does not
prove runtime drainage: the host intent must bind to a cleanup-verified stopped
owner or an operation in independently verified collected checkpoint history.
Its host timestamp must lie within that owner's host start/exit interval.

## Clock domains

The observed host intent started at21:15:10.099342859Z; the guest result started
at21:15:09.747700793Z and completed at21:15:09.750019956Z. The owner host interval
was21:13:00.063505668Z–21:16:26.1974491Z. The guest clock may be behind or ahead;
completed result timestamps are checked only against each other. No equality or
ordering comparison between guest result time and host intent/stop time is used.
Host intent/retention and stopped-owner timestamps retain their own comparisons.

## Validation boundary

A new actual-walker Linux test covers the captured clock-skew form, get payload,
guest clock ahead, empty content, expiry with/without retained result, and negative
identity/hash/owner/time/payload/retention/permissions/link/unknown/entry-bound
cases. Both pre-hook and corrected Linux amd64 test binaries were compiled for
root's isolated test runner. The pre-hook positive case is expected to fail at the
old unknown-parent branch; the corrected cases must pass without skips as root.
Compilation alone is not Linux execution or proof of retained installation cleanup.

No remote commands, runtime metadata edits, deletions, witness reset or forwarding
changes were performed during implementation. Root owns final review, actual
Linux validation and any subsequent typed retained-state recovery.

## Actual Linux regression and review evidence

Root reviewed exact source `b25d2dae2aedf1b82d9364923d139764337cfc4c` with no
blocking findings. Linux amd64 compilation/vet and diff checks passed locally.
Root then ran native Linux ARM64 binaries against root-owned fixtures:

- Pre-hook binary SHA256
  `7e2e1216da83376523191ec9aa95b5418301968feab8cae1d325c6a46921ea57`
  rejected the valid captured-clock-skew upload case as expected. The retained
  before-run artifact ends in `0ke98yyr`; its container-preservation check passed.
- Corrected exact-source binary SHA256
  `1b4bb4c3e2976a62c11f139814addab8ac2e177c032e48e25d3560ecbff4936a`
  passed all 34 guest-file subcases and all 17 existing guest-exec subcases,
  without skips, test process exit 0. Private evidence:
  `/Users/cristian/.local/share/agents-cloud-reboot-atomic-b25d2da-after-hp7s3oha`.
- The outer after-run harness assertion **failed** because its all-container
  before/after comparison reported `original_containers_preserved=false`.
  Root's Docker event inspection showed concurrent unrelated `cw-render-*`
  create/destroy activity at epoch1794778465, while this runner created/destroyed
  only its owned `ac-reboot-atomic-7545430b` container. Preserve that failed runner
  receipt; the passing test process is not a full unchanged-environment claim.
  No redundant rerun or unrelated-container action was performed.

A separate unshipped diagnostic binary was prepared from exact b25 source plus
one diagnostic-only wrapper. It requires root and an explicit environment target
match, and calls only `drainedWorkspace` with a 60-second context for the fixed
retained e604 workspace. It is not vmctl/network-recover, performs no release or
forwarding mutation, and has not been executed by this agent. Its metadata lives
under `/Users/cristian/.local/share/agents-cloud-tools/forwarding-drain-diagnostic-b25d2da-wnxguu8q`.
Root subsequently verified the diagnostic binary SHA256
`99ea11da096d149d326c56780027c8a5454a228ace12bc65f8a0e0f97f43f038`,
uploaded it to the explicitly owned diagnostic directory and ran only the fixed
read-only target test. The actual retained e604 workspace check passed in0.02s,
QGA66766 exit0. No recovery, forwarding mutation or resource release occurred.
The source wrapper SHA256 is
`e235cc81af9f34cb12a515b5d74f81d02ca85f6d9c8288976153776c4ab87736`.
This is actual drain-verifier evidence, not a successful network-recover command.

The feature branch also composed current integration
`78107cb` without conflicts; only the existing witness fix/tests/docs were added
from base. The guest-file implementation and its tests remain identical to the
reviewed/tested b25 source. Actual scoped forwarding recovery remains root-owned
and pending final merge/preflight.

## Actual scoped forwarding recovery

After PR #189 merged, root used the normal shipping `vmctl` built from exact
`b25d2dae2aedf1b82d9364923d139764337cfc4c`, SHA256
`6ae89bfdc98bff4a466ea820f5574d3a46d52d963e02bcb9865abd22c6e01a86`.
At `2026-11-15T21:38:08.357204Z`, QGA66824 completed exit0 with typed result
`scope=owned_same_boot_forwarding`, `status=rolled_back`, and empty stderr.
This was the shipping command, not the earlier read-only diagnostic wrapper.

The separate read-only verification, QGA66867, matched forwarding against both
the installation intent's before-state and the original fixture baseline.
`ip_forward` was0, matching its original value. Existing intent/complete journal
hashes were unchanged; recovery added the typed rollback/rolled-back records.
[Sanitized recovery and verification evidence](evidence/network-e604-forwarding-recovery.json)
records exact source/binary and before/after journal hashes. The remote owning
records are `/opt/agents-cloud-lab/drain-diagnostic-b25d2da/network-recover-result.json`
and `forwarding-verified.json`; only the sanitized export is committed.

Parent snapshots were independently compared locally and are identical excluding
`observed_at`, covering containers, services, normalized firewall hash and VM UUID.
The retained private inputs are:

- `/Users/cristian/.local/share/agents-cloud-tools/e604-recovery-parent-before.json`,
  SHA256 `aa7c4b28a0c0aca688a81cfb2585bb7a81a90ef6d56bba4649afe1c4b3b13e47`.
- `/Users/cristian/.local/share/agents-cloud-tools/e604-recovery-parent-after.json`,
  SHA256 `f5cdbec0b81a373e640aba30490efcecd85ea3f4ec1eb651bb9e03d7dd086884`.

This later parent comparison does not replace the earlier Colima test-runner's
failed container-baseline assertion; the environments and observation windows
are distinct. Both records remain preserved.

The original report, work directory, schema, runtime/installation state and
consumed witness journal remain retained. Forwarding rollback is **not** full
fixture cleanup, accepted checkpoint continuity, a successful two/100-cycle run,
or proof that all control-plane holds were released. Scoped archival/cleanup is
separate work and has not been performed by this documentation agent.
