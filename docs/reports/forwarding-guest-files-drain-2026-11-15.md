# Typed guest-file history in forwarding drain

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
