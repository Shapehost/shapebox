# Compressed publication integration gates

The opt-in codec, engine and S3 source foundation does not enable CP/node/helper
publication admission. This checklist records the next integration contracts;
local measurements and storage-fixture acceptance do not close these gates.

- **Admission identity:** Persist explicit manifest version/format and encoder
  profile in publication rows and idempotency request hashes in
  `internal/machines/publication_admission.go`. Legacy rows resolve to v1;
  configuration changes must not reinterpret undispatched work.
- **Command identity:** Add exact selectors to ExportCommand v2 in
  `internal/hostruntime/persistent_snapshot_export.go` and dispatch/load matching
  in `internal/machines/publication_delivery.go`. Omit new fields from v1 wire
  bytes and retain historical hash vectors. Unknown profiles fail closed.
- **Compatibility:** Require an authoritative compatible node/helper gate before
  dispatch and exact Go 1.27.3 profile for new encoded writes. Backend identity is
  not codec capability. Keep new admission disabled until this is qualified;
  historical receipt-only cleanup remains possible without an available encoder.
- **Authority and replay:** Existing execution grants bind command hash, node,
  generation and operation. Keep those bindings, ExportDecision wire, lease/drain
  ordering and terminal receipts. Teach node publication journals and helper export
  records both command versions without reinterpreting legacy bytes. Select
  versioned engine operations from the immutable command, not a mutable default.
- **Restore:** Carry expected publication version in the CP restore source and
  machine-command/import-spec identity with legacy omission semantics. Update
  `internal/nodeclient/publication_restore.go` to use versioned pinned restore.
  Keep one stable legacy-named manifest locator, no alternate-key probing, and
  source/version/manifest-hash checks before destination writes.
- **Disk versus memory:** `PublicationStagingMiB=40` is charged against DiskMiB
  in CP admission and helper accounting. It is not a node-process heap/RSS cap.
  Preserve disk reservation/release semantics. Separately define and enforce
  process memory/concurrency resources using actual engine/S3 observations,
  baseline, codec and SDK buffers, GC retention and allowed simultaneous work.
  Do not choose a new disk-staging constant to address measured heap use.
- **Remote debt:** Retain logical remote charges without compression discounts.
  Conflicting manifest publication may leave earlier uploaded chunks; hold debt
  until confirmed disposition. Exact-key fixture cleanup must include gzip stored
  digests. Fixture disposal is not product retention or garbage collection.
- **Acceptance:** Require legacy hashes, mixed versions, unsupported capability,
  exact concurrent replay, per-boundary interruption/lost replies, corruption,
  pinned restore, cancellation/drain and actual memory/concurrency tests. Then
  qualify the installed managed publication/restore/cleanup flow with preservation
  evidence. Source-unavailable second-host restore, provider durability,
  retention/GC and full M4 remain separate open gates.
