# Reboot collection on a shared workspace, 16 December 2026

**Only one unfinished collection may be admitted per node and workspace
path.** Two retired machines can share a recovery graph. Before recording
its first collection intent, the [Linux helper](../../internal/hostruntime/reboot_collection_linux.go)
checks the entire graph against inventory. Removing the first owner's files
changes that graph and would strand a second command issued against it.
The helper's execution lock alone cannot prevent that second admission.

[Admission](../../internal/machines/reboot_collection.go) locks the node row,
returns an exact request replay if one exists, then checks new requests
against unfinished collections across registrations on the node. It uses
the final registered root component, which [registration validation](../../internal/hostruntime/reboot_retirement.go)
binds to the graph's workspace. A missing path on a pending registration
blocks admission on that node. The check precedes the owner-specific paths.

Wait for the first collection receipt to be recorded. Register and confirm
the remaining graph before requesting collection of the next owner.
An expired authorization window alone does not clear a pending collection.
The guard prevents new overlaps and leaves existing commands unchanged.

## PostgreSQL integration evidence

Before the fix, the second request succeeded both through the original
registration and through a different registration of the same graph.
After the fix, the [shared-root regression](../../internal/machines/reboot_collection_shared_root_integration_test.go)
passed three consecutive runs. The wider selection of 14 reboot collection
tests also passed, including this regression.

- Both cases returned `ErrConflict` without a peer operation ID. The
  recorded reservation, checkpoint holds, copy releases, collection rows
  and audit count checked by the fixture were unchanged.
- The first request replayed with the same command digest before and
  after receipt completion. The obsolete full graph was refused after
  completion. A fresh registration of the remaining owner admitted a
  distinct command using the previously refused request key.
- The busy query returned false for a different node with the same path
  and for a different path on the same node.

## Concurrent admission

The concurrent test holds the node row while two clients submit different
owners through distinct registrations for the same graph. Before releasing
the row, it checks PostgreSQL lock activity for two waiting sessions on
the nodes table. Exactly one client received a valid command bound to its
owner and registration. The other received `ErrConflict` without an operation
ID. The sole pending collection on the node matched the winning operation.

All three shared-root tests passed in each of three fresh PostgreSQL 16.16
clusters with the Go race detector enabled. Each cluster shut down cleanly.
To repeat against a disposable test database with
`SHAPEBOX_TEST_DATABASE_URL` set, run

```sh
go test -tags integration -race -count=1 -v -run '^TestRebootCollectionSharedRoot' ./internal/machines
```

Receipt completion used a fixture. These control plane tests did not
remove files on a rebooted Linux host.
