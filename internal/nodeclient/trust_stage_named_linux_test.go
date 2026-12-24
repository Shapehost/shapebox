package nodeclient

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTrustStageApplyNamed(t *testing.T) {
	t.Run("current", func(t *testing.T) {
		x := newSEC90Trust(t)
		p, err := TrustStageApplyNamed(x.req, x.to)
		if err != nil || p.AlreadyApplied || p.ToSHA256 != x.to || sha256Hex(readFile(t, x.req.NodeCAFile)) != x.to {
			t.Fatal("named apply failed", err)
		}
		if replay, err := TrustStageApplyNamed(x.req, x.to); err != nil || !replay.AlreadyApplied {
			t.Fatal("named replay failed", err)
		}
	})

	for _, target := range []string{"state", "ca"} {
		for _, change := range []string{"missing", "replaced", "busy", "symlink ancestor"} {
			t.Run(target+"/"+change, func(t *testing.T) {
				x := newSEC90Trust(t)
				state, ca := x.req.StateDirectory, x.ca
				dir := ca
				if target == "state" {
					dir = state
				}
				before, stateIno := sec90Ino(t, x.req.NodeCAFile), sec90Ino(t, state)
				want := ErrTrustStageDrift
				if change == "symlink ancestor" {
					// The same inode is reachable through this alias.
					alias := filepath.Join(t.TempDir(), "alias")
					if err := os.Symlink(x.n.dir, alias); err != nil {
						t.Fatal(err)
					}
					if target == "state" {
						x.req.StateDirectory = filepath.Join(alias, filepath.Base(state))
					} else {
						x.req.NodeCAFile = filepath.Join(alias, filepath.Base(ca), "node-ca.pem")
					}
				} else {
					// Move the directory synchronously in stateRootOpenedHook.
					// A replacement carries the same inputs as the original.
					moved := sec90OnStatePin(t, dir, change != "missing")
					if target == "state" {
						state = moved
					} else {
						ca = moved
					}
					if change == "busy" {
						// The original CA lock must precede the name check.
						if err := unix.Flock(int(x.caFD.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
							t.Fatal(err)
						}
						want = ErrTrustStageBusy
					}
				}
				journalSyncHook = func(f *os.File) error {
					t.Errorf("unexpected publication barrier at %s", f.Name())
					return nil
				}
				defer func() { journalSyncHook = nil }()
				if _, err := TrustStageApplyNamed(x.req, x.to); !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
				pem := filepath.Join(ca, "node-ca.pem")
				if sec90Ino(t, pem) != before || !bytes.Equal(readFile(t, pem), x.original) {
					t.Fatal("original CA changed")
				}
				if sec90Ino(t, state) != stateIno {
					t.Fatal("original state directory missing")
				}
				for _, root := range []string{state, x.n.cfg.StateDirectory} {
					if sec90Ino(t, filepath.Join(root, NodeCARebindFile)) != 0 {
						t.Fatal("unexpected rebind record", root)
					}
				}
				if change == "missing" && sec90Ino(t, dir) != 0 {
					t.Fatal("displaced directory recreated")
				}
				if target == "ca" && (change == "replaced" || change == "busy") && !bytes.Equal(readFile(t, x.n.cfg.NodeCAFile), x.original) {
					t.Fatal("replacement CA changed")
				}
			})
		}
	}
}
