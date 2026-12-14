# PostgreSQL sequence consistency during restore, 14 December 2026

A [scheduled backup test](../../internal/cprecovery/schedule_integration_test.go)
created a sequence with maximum 9,007,199,254,740,993. A copy of the
inventory listed 9,007,199,254,740,992 instead. The test recomputed the
file digest and left the dump and current sequence value unchanged.
Before the fix, the scratch restore reported success with 127 tables
and 110 synthetic rows despite this difference.

The [inventory comparison](../../internal/cprecovery/inventory.go) now
preserves PostgreSQL integer values when sorting JSON keys. Previously,
decoding the catalog through floating point rounded both limits to the
same value. Scratch and fenced restores share this comparison.
[Unit cases](../../internal/cprecovery/inventory_test.go) cover changes of
one to the maximum, minimum and increment. They also check that object
key order and spacing are immaterial and trailing documents are refused.

## Local verification

The race detector run used Go 1.27.3 and a disposable PostgreSQL 16.16
cluster listening only on a private Unix socket. The valid scratch
restore reported 2,635 ms. The two altered inventories, one with an
incorrect table count and one with the changed sequence maximum, both
failed verification. Both scratch databases were dropped. The scheduled
cycle took 21.95 seconds. A final catalog query found zero databases
with the scratch prefix. The cluster stopped and its directory was removed.

For a repeat run, set `SHAPEBOX_TEST_DATABASE_URL` to a disposable local
database and `SHAPEBOX_TEST_POSTGRES_BIN` to its client directory. Check
that the scheduled test and both subtests ran.

```sh
go test -p 1 -race -v -count=1 -run '^Test(ScheduledBackupCycle|InventorySequenceBounds)$' ./internal/cprecovery
```

This exercise measured scratch verification on one computer.
[L12](../plans/completion/delegation.md#l12) still requires an independent
installation, artifact and key recovery, guest proof and measured recovery
time and data age.
