//go:build linux

package nodeclient

// SEC-90 slice 4 review: the checks readHostStackBaseline and the
// trust-stage apply make on their own, beside the moves the race and
// move-away suites reach.

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/ccycv/agents-cloud/internal/hoststack"
)

// The baseline read below the pinned state directory keeps ReadBaseline's
// file checks: a baseline open to group or other, or owned by another
// account, is unsafe, not absent.
func TestSEC90BaselineChecksModeAndOwner(t *testing.T) {
	c, want := sec90Baseline(t)
	path := c.hostStackBaselinePath()
	for _, mode := range []os.FileMode{0o440, 0o404, 0o600 | 0o040} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if b, err := readHostStackBaseline(c.cfg.StateDirectory, os.Getuid()); b != nil || !errors.Is(err, hoststack.ErrUnsafeBaseline) {
			t.Errorf("mode %#o: baseline %v, %v", mode, b, err)
		}
	}
	if err := os.Chmod(path, hoststack.BaselineMode); err != nil {
		t.Fatal(err)
	}
	if b, err := readHostStackBaseline(c.cfg.StateDirectory, os.Getuid()+1); b != nil || !errors.Is(err, hoststack.ErrUnsafeBaseline) {
		t.Errorf("foreign owner: baseline %v, %v", b, err)
	}
	if err := sec90ReadBaseline(c, want); err != nil {
		t.Fatalf("restored: %v", err)
	}
}

// The apply writes the rebind record with the owner of the pinned state
// directory and node-ca.pem with its old mode and owner, as the path
// writer did.
func TestSEC90TrustStageKeepsOwnersAndMode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	x := newSEC90Trust(t)
	state := x.n.cfg.StateDirectory
	if err := os.Chown(state, 4242, 4243); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chown(state, 0, 0) })
	if err := os.Chown(x.n.cfg.NodeCAFile, 4244, 4245); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(x.n.cfg.NodeCAFile, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustStageApply(x.req, x.to); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		path     string
		uid, gid uint32
		mode     os.FileMode
	}{{filepath.Join(state, NodeCARebindFile), 4242, 4243, 0o600}, {x.n.cfg.NodeCAFile, 4244, 4245, 0o400}} {
		st, err := os.Lstat(f.path)
		if err != nil {
			t.Fatal(err)
		}
		sys := st.Sys().(*syscall.Stat_t)
		if sys.Uid != f.uid || sys.Gid != f.gid || st.Mode() != f.mode {
			t.Errorf("%s: %d:%d %v, want %d:%d %v", f.path, sys.Uid, sys.Gid, st.Mode(), f.uid, f.gid, f.mode)
		}
	}
}
