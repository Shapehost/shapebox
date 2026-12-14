# Checkpoint transfer inventory refusals, 14 December 2026

Revision `f811e29eb` adds the first refusal checks from
[durable suspend §5.4](../design/m5-06-durable-suspend-fenced-recovery.md#54-reboot-inventory-ckp-06-and-teardown-ckp-02).
It gives recovery and teardown operators a specific reason and a relative
path. An unsupported transfer still blocks the inventory. No record grants
retirement, registration or collection authority.

## Reproduction and behavior

On a disposable Linux filesystem, the [test](../../internal/hostruntime/reboot_inventory_checkpoint_export_linux_test.go)
published four synthetic artifacts, recorded source exit and inspected
the suspended owner. It then used the [local export hold](checkpoint-export-hold-2026-12-14.md).
Before this change both inventory readers returned a generic unsupported
record error with the path embedded in the reason and an empty path field.

The [Linux inventory walker](../../internal/hostruntime/reboot_inventory_linux.go)
and teardown path check now use the following classifications under
`fleet/<owner>/checkpoint-artifacts/`. Identifiers are 32 lowercase hex digits.

| Evidence | Refusal |
| --- | --- |
| `<id>.export-hold.json`, including a malformed record | `checkpoint_export_history` |
| `<id>/import.json` | `checkpoint_import_history` |
| `<id>.ownership.json` with phase `relinquished` | `checkpoint_export_history` after the existing version 3 transition check |

The first two decisions use only the exact path. The
[ownership check](../../internal/hostruntime/reboot_inventory_transition_linux.go)
uses the captured metadata. A contradictory version 3 ownership fixture
still received `transition_history_cross_generation`. The current store
already uses that version for transitions. A version alone cannot identify
a future import. Unrelated paths and near matches retain their existing
validation. Neither reader changed the record bytes. Exact release of the
real fixture hold restored the original recovery graph digest.

## Verification and limits

Go 1.27.3 built the tests for Linux arm64 with CGO disabled. A disposable
local Alpine container ran as root with networking disabled, a synthetic
machine ID and an executable private tmpfs for both temporary directories.
All 21 top-level runs passed with no skips. Native macOS arm64 and Linux
amd64 vet passed for `internal/hostruntime`. Reproduce the selected tests
in a [protected Linux test environment](../testing/hostruntime-test-environment.md).

```sh
go test -p 1 -v -count=3 ./internal/hostruntime \
  -run '^TestRebootInventory(CheckpointExportHold|CheckpointTransferHistory|CheckpointTransferPaths|RelinquishedOrdering|ReadsRealProtectedOldBootFiles|RefusesTransitionStoreMetadata|WarmCheckpointRealPayloadClosure)$'
```

The relinquishment and import markers were synthetic. Import staging and
intent paths still need a defined writer. S8 also requires settled and
unsettled transfer adapters, control-plane ownership checks, teardown
binding and installed reboot evidence. No live node rebooted or transferred
a checkpoint during these tests.
