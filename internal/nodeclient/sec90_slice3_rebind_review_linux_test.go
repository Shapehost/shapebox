//go:build linux

package nodeclient

// SEC-90 slice 3 review (rv998c): the OPS-05 K3 rebind (rebindNodeTrust,
// merged from #1000) reads node-ca-rebind.json and saves identity.json below
// the state directory openClient pinned. Reading the record by path or
// saving through c.save() (which pins the state directory again by path)
// passed every nodeclient test: no fixture rebound with the pinned state
// directory moved away.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
)

// sec90BoundHashAt is the node CA hash bound in dir's identity.json.
func sec90BoundHashAt(t *testing.T, dir string) string {
	t.Helper()
	var s state
	if err := json.Unmarshal(readFile(t, filepath.Join(dir, "identity.json")), &s); err != nil {
		t.Fatal(err)
	}
	return s.NodeCAHash
}

// sec90StagedTrustNode is an enrolled node whose node-ca.pem trust-stage
// has replaced with a two-CA set and whose rebind record waits for the
// agent's next open. It returns the bound and the staged hash.
func sec90StagedTrustNode(t *testing.T) (trustNode, string, string) {
	t.Helper()
	c1, c2 := newTrustCA(t), newTrustCA(t)
	n := newTrustNode(t, c1.pem, c1)
	bound := boundHash(t, n)
	n.apply(t, stageRequest(n, c2))
	staged := sha256Hex(readFile(t, n.cfg.NodeCAFile))
	if staged == bound || boundHash(t, n) != bound {
		t.Fatal("stage did not leave a pending rebind")
	}
	return n, bound, staged
}

// The pinned state directory is moved away right after openClient pins it,
// and a copy of its files whose rebind record is not a record takes its
// path ("replaced"), or nothing does ("missing"). The open must bind the
// staged set in the pinned directory only.
func TestSEC90NodeTrustRebindActsBelowPinnedState(t *testing.T) {
	for _, phase := range []string{"replaced", "missing"} {
		t.Run(phase, func(t *testing.T) {
			n, bound, staged := sec90StagedTrustNode(t)
			state := n.cfg.StateDirectory
			moved := sec90OnStatePin(t, state, phase == "replaced")
			if phase == "replaced" {
				stateRootOpenedHook = sec90AfterPin(stateRootOpenedHook, func() {
					if err := os.WriteFile(filepath.Join(state, NodeCARebindFile), []byte("not a record"), 0o600); err != nil {
						t.Error(err)
					}
				})
			}
			c, err := Open(n.cfg)
			stateRootOpenedHook = nil
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			c.Close()
			if got := sec90BoundHashAt(t, moved); got != staged {
				t.Errorf("the pinned directory binds %s, want the staged %s", got, staged)
			}
			if phase == "replaced" {
				if got := sec90BoundHashAt(t, state); got != bound {
					t.Errorf("the identity at the state path changed: binds %s, want %s", got, bound)
				}
			} else if _, err := os.Lstat(state); !os.IsNotExist(err) {
				t.Errorf("something was created at the state path: %v", err)
			}
			for _, d := range []string{moved, state} {
				entries, err := os.ReadDir(d)
				if os.IsNotExist(err) {
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range entries {
					if strings.HasPrefix(e.Name(), ".") {
						t.Errorf("%s holds a temporary file %s", d, e.Name())
					}
				}
			}
		})
	}
}

// The rebind's identity save keeps the state-record barriers: the new
// identity's inode is fsynced before its name points at it, and the state
// directory is fsynced last, once identity.json holds the new inode.
func TestSEC90NodeTrustRebindBarriers(t *testing.T) {
	n, _, staged := sec90StagedTrustNode(t)
	state := n.cfg.StateDirectory
	fx := hostpathtest.Record{Root: state, Target: filepath.Join(state, "identity.json")}
	before := sec90Ino(t, fx.Target)
	barriers := sec90StateBarriers(t, fx, func() error {
		c, err := Open(n.cfg)
		if err == nil {
			c.Close()
		}
		return err
	})
	after := sec90Ino(t, fx.Target)
	if sec90BoundHashAt(t, state) != staged {
		t.Fatal("the open did not bind the staged set")
	}
	if len(barriers) == 0 {
		t.Fatal("no barrier")
	}
	last := barriers[len(barriers)-1]
	if last.what != "state" || after == 0 || after == before || last.recordAt != after {
		t.Errorf("the state directory was not fsynced last, after the identity was published (%d, then %d): %+v", before, after, barriers)
	}
	if !sec90HasFileBarrier(barriers, after, before) {
		t.Errorf("the new identity was not fsynced before it was published: %+v", barriers)
	}
}
