package nodeclient

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTrustStageConfigurationLock(t *testing.T) {
	current, next := newTrustCA(t), newTrustCA(t)
	n := newTrustNode(t, current.pem, current)
	req := stageRequest(n, next)
	plan, err := TrustStagePlanFor(req)
	if err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(req.StateDirectory, NodeCARebindFile)
	parent := filepath.Dir(req.NodeCAFile)
	dir, err := os.Open(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	lock := func(mode int) {
		t.Helper()
		if err := unix.Flock(int(dir.Fd()), mode|unix.LOCK_NB); err != nil {
			t.Fatal("configuration directory lock", err)
		}
	}
	unchanged := func(path string) func() {
		t.Helper()
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		data := readFile(t, path)
		return func() {
			t.Helper()
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || !bytes.Equal(data, readFile(t, path)) {
				t.Fatal("trust file changed", path, err)
			}
		}
	}
	original := unchanged(req.NodeCAFile)
	unstaged := func() {
		t.Helper()
		original()
		if _, err := os.Lstat(record); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected rebind record", err)
		}
	}
	busy := func(replay bool) {
		t.Helper()
		got, err := TrustStagePlanFor(req)
		if err != nil || got.ToSHA256 != plan.ToSHA256 || got.AlreadyApplied != replay {
			t.Fatal("read-only plan under configuration lock", err)
		}
		if _, err := TrustStageApply(req, plan.ToSHA256); !errors.Is(err, ErrTrustStageBusy) {
			t.Fatal("expected configuration lock contention", err)
		}
	}
	for _, mode := range []int{unix.LOCK_SH, unix.LOCK_EX} {
		lock(mode)
		busy(false)
		unstaged()
		lock(unix.LOCK_UN)
	}
	if _, err := TrustStageApply(req, plan.FromSHA256); !errors.Is(err, ErrTrustStagePlanChanged) {
		t.Fatal("expected stale plan refusal", err)
	}
	unstaged()
	lock(unix.LOCK_EX)
	lock(unix.LOCK_UN)

	// Both files are visible at the final directory barrier. A second apply
	// in this process must still take the lock before its replay shortcut.
	checked := false
	defer func() { journalSyncHook = nil }()
	journalSyncHook = func(f *os.File) error {
		if f.Name() == parent && !checked {
			checked = true
			ca, rebind := unchanged(req.NodeCAFile), unchanged(record)
			busy(true)
			ca()
			rebind()
		}
		return nil
	}
	applied, err := TrustStageApply(req, plan.ToSHA256)
	journalSyncHook = nil
	if err != nil || applied.AlreadyApplied || !checked || sha256Hex(readFile(t, req.NodeCAFile)) != plan.ToSHA256 {
		t.Fatal("retry failed to publish under lock", err)
	}
	ca, rebind := unchanged(req.NodeCAFile), unchanged(record)
	lock(unix.LOCK_EX)
	lock(unix.LOCK_UN)
	if replay, err := TrustStageApply(req, plan.ToSHA256); err != nil || !replay.AlreadyApplied {
		t.Fatal("unlocked replay failed", err)
	}
	ca()
	rebind()
	lock(unix.LOCK_EX)
	lock(unix.LOCK_UN)
}
