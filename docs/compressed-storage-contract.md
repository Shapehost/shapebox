# Explicit v2 local storage contract

This is an opt-in lab tool, not a default publication change. The existing
`lab-storage-contract` behavior and v1 record remain unchanged. Add
`--compressed-v2` for every invocation against a new private record:

```
lab-storage-contract --compressed-v2 --mode prepare --record /absolute/private/v2-record.json
lab-storage-contract --compressed-v2 --mode verify --record /absolute/private/v2-record.json
lab-storage-contract --compressed-v2 --mode negative --record /absolute/private/v2-record.json
lab-storage-contract --compressed-v2 --mode cleanup --record /absolute/private/v2-record.json
```

Root, the exact isolated lab hostname/UUID, the existing explicit environment
credentials, loopback endpoint and lab bucket guards still apply. No credentials
are written to the record or report. The existing crash-after-object mode is not
supported in this v2 contract. Records cannot switch modes. A v1 record fails in
v2 mode, and a v2 record fails in the original mode.

Before any backend write, the canonical protected record durably fixes a fresh
random run ID, encoder profile, three publication/source/pinned-manifest plans,
and all eight exact relative object keys. The namespace is
`lab-contract-v2/<run ID>`. Reads recompute the full deterministic plan and require
byte-identical canonical records. Unexpected or partial records fail closed and
remain available for inspection.

The positive pair has 16 MiB root (8 MiB zero and 8 MiB compressible content) and
8 MiB deterministic incompressible data. The fixture requires all three encoding
types. Separate v1/v2 publications restore through versioned pinned APIs, including
zero overwrite of nonzero scratch and full pair equality. Logical source sizes
remain identical; no control-plane reservations, databases or defaults are changed.
This proves no compressed-billing or control-plane charge behavior.

Negative testing uses a separate project keyspace even where content digests are
shared. It publishes a dedicated v2 copy through a wrapper that reports failure
after a successful real S3 PUT; exact readback resolves that injected ambiguity.
This is not a real network-loss test. It checks wrong-pin rejection before writes,
corrupts only its planned negative gzip object, verifies rejection, deletes that
object and verifies missing-object rejection, restores the exact original object,
then verifies all three publications. Positive keys are never corrupted.

Cleanup deletes only keys from the validated private record and checks each is
absent through GET. It never lists objects or deletes a prefix. Failure reports
retain `cleanup_started` without claiming completion; the record is never removed,
so interrupted cleanup can be retried using the exact original plan. Run cleanup
also after failed prepare/negative tests. The final report must show
`all_exact_owned_keys_absent` and `passed` before claiming storage cleanup.

Source tests and compilation do not prove SeaweedFS behavior. Actual local-storage
acceptance requires the parent orchestrator to execute all four modes, retain the
sanitized receipts and verify owned fixture cleanup after the current live run.
No independent-host durability, guest boot, or production storage claim follows.
