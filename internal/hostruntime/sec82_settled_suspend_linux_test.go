//go:build linux

package hostruntime

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func sec82SettledHistory(t *testing.T, parent string) (workspace, intent string) {
	t.Helper()
	s, _, _ := checkpointCommandFixture()
	runtime := checkpointRuntimeFixture(s.Source.StartOperationID, s.Source.StartCommandSHA256, s.Compatibility.HostBootID)
	abort, receipt := settledAbortRecords(t, s, runtime)
	workspace = filepath.Join(parent, s.Source.DiskOwnerOperationID)
	dir := filepath.Join(workspace, "persistent-checkpoints")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for suffix, value := range map[string]any{
		suspendIntentSuffix:       s,
		suspendAbortIntentSuffix:  abort,
		suspendAbortReceiptSuffix: receipt,
	} {
		if err := writeExclusive(dir, s.Source.SuspendOperationID+suffix, value); err != nil {
			t.Fatal(err)
		}
	}

	return workspace, filepath.Join(dir, s.Source.SuspendOperationID+suspendIntentSuffix)
}

// VerifySettledSuspendHistory reads one intent to bind the full projection.
// Check the initial pair of barriers independently of the projection's own
// directory sync and subsequent reads of the same records.
func TestSEC82SettledSuspendReadBarriers(t *testing.T) {
	requireRootOwnedNamespace(t)
	workspace, intent := sec82SettledHistory(t, t.TempDir())
	dir := filepath.Dir(intent)
	fileIno, dirIno := hjInode(t, intent), hjInode(t, dir)
	verify := func() error { return VerifySettledSuspendHistory(t.Context(), workspace) }
	replay := func() {
		t.Helper()
		log, err := hjLogOps(t, verify)
		if err != nil {
			t.Fatal("settled history", err)
		}
		if len(log.ops) < 2 || log.ops[0].Kind != "fsync" || log.ino[0] != fileIno ||
			log.ops[1].Kind != "dirfsync" || log.ino[1] != dirIno {
			t.Fatalf("want intent then journal sync, got %v on inodes %v", log.ops, log.ino)
		}
	}
	replay()
	for i, want := range []error{ErrRecoveryRequired, unix.EIO} {
		calls := 0
		err := func() error {
			defer func() { durableHook = nil }()
			durableHook = func(op durableOp) error {
				if !op.Done {
					calls++
					if calls == i+1 {
						return unix.EIO
					}
				}
				return nil
			}
			return verify()
		}()
		if calls != i+1 || !errors.Is(err, want) {
			t.Fatalf("failure at barrier %d: %d operations, got %v, want %v", i+1, calls, err, want)
		}
		replay()
	}
}
