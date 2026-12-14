# S34 checkpoint journal evidence, 14 December 2026

[OPS-13](../security/findings-register.md#ops-13) and
[CKP-23](../security/findings-register.md#ckp-23) remain open.
The [offline checker](../../tools/checkpoint-journal-summary/main.go)
summarizes selected records from a previously exported incident interval.
It reads only standard input. No live journal was read, no logging settings
changed and no export was sent anywhere. The operator chooses the incident
window and the retention policy for the restricted original records.

## Inputs and interpretation

Follow the [failure procedure](../runbooks/checkpoint-resume-diagnostics.md#after-a-failure)
to preserve the original evidence promptly. Work on an authorized offline
copy. Select only the helper's `checkpoint_resume_failure` and
`checkpoint_transition_resume_failure` messages and the node's
`checkpoint_resume_failure_cause` messages. Keep the systemd JSON envelope
for every selected row, including `_MACHINE_ID`, `_BOOT_ID`, `_SYSTEMD_UNIT`,
`__CURSOR`, `__REALTIME_TIMESTAMP`, `__MONOTONIC_TIMESTAMP` and `MESSAGE`.
Use the default Go logger or `SHAPEBOX_LOG_FORMAT=json` records. The
optional slog text format is unsupported. Combine rotated segments in
forward journal order with no overlapping cursors. Keep the input private.

Use an independently established machine ID and boot ID, both 32 lowercase
hexadecimal digits without hyphens. Supply the inclusive start and exclusive
end of a completed incident interval in RFC 3339 with microsecond precision
or coarser. There is no default interval. With the reviewed tool built from
the repository root, an offline invocation looks like this.

```sh
go build -o checkpoint-journal-summary ./tools/checkpoint-journal-summary
./checkpoint-journal-summary -machine-id "$MACHINE_ID" -boot-id "$BOOT_ID" \
  -from "$FROM" -until "$UNTIL" < "$SELECTED_EXPORT"
```

The checker accepts at most 4,096 newline-terminated records, each at most
16 KiB including its newline, and 8 MiB total. These are parser bounds.
It reuses the [product validator](../../internal/machines/checkpoint_resume_failure.go)
for ordinary and transition attempts. Each helper record can match one
subsequent node cause with the same checkpoint, operation, command digest,
attempt kind, phase and full typed cause. A node reporting an unavailable
cause never satisfies a match.

| Exit | Meaning |
| --- | --- |
| 0 | At least one pair and all selected causes matched. |
| 1 | Unmatched helper, unmatched node cause or unavailable cause. Inspect the restricted originals and adjacent segments. |
| 2 | Invalid input, window or output failure. Discard any output. |

The only summary fields are integer counts for `helper_failures`,
`node_failures`, `matched_causes`, `unmatched_helper`,
`unmatched_node_cause` and `node_cause_unavailable`. Preserve the original
records separately. A matched summary cannot detect an entirely missing
pair, establish export authenticity or prove journald persistence, crash
survival, complete delivery to the control plane, cleanup or safe replay.
Reconcile the protected intent and control-plane records independently.

## Verification

All seven [synthetic tests](../../tools/checkpoint-journal-summary/main_test.go)
passed under `go test -race -count=1 ./tools/checkpoint-journal-summary`
on macOS ARM64. Fixtures exercised ordinary and transition attempts in
both supported formats, missing and overlapping rotated segments, changed
attempts and causes, a stale timestamp, a different boot or machine, a
backward monotonic timestamp, duplicate fields, malformed and oversized
records, record and byte limits, missing and future bounds, and a fixed
subprocess error with no raw input. The output checks compare the complete
summary against the six expected counts.

Installed acceptance still needs independent evidence of the selected
host retention configuration, collection before and after rotation and
a host interruption, and verification of any separately approved shipping
destination. No retention period or shipping destination was selected.
