//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTransitionResumeLookupCommittedAuthority(t *testing.T) {
	for _, mode := range []string{"running", "graceful", "missing_receipt", "wrong_key", "wrong_command", "missing_authorization"} {
		t.Run(mode, func(t *testing.T) {
			kind := "running"
			if mode == "graceful" {
				kind = mode
			}
			f, q, public := transitionObservationDiskFixture(t, kind)
			c := q.Resume.Command
			m := f.managers[c.Manifest.Source.DiskOwnerOperationID]
			dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
			if mode == "missing_receipt" {
				if e := os.Remove(filepath.Join(dir, c.Identity.OperationID+".transition-resumed.json")); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "missing_authorization" {
				if e := os.Remove(filepath.Join(dir, c.Identity.OperationID+".transition-execution.json")); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "wrong_key" {
				key, _ := executiongrant.GenerateKey()
				s, _ := executiongrant.NewSigner(key)
				public = s.PublicKey()
			}
			if mode == "wrong_command" {
				c.Identity.OperationID = strings.Repeat("0", 32)
			}
			before := transitionObservationTree(t, m.p.Workspace)
			r, found, e := f.LookupTransitionResume(context.Background(), c, public)
			if mode == "running" || mode == "graceful" {
				if e != nil || !found || r.SHA256() != q.Resume.SHA256() {
					t.Fatal("committed lookup", found, e)
				}
			} else if found {
				t.Fatal("partial/foreign receipt accepted", mode, e)
			}
			if after := transitionObservationTree(t, m.p.Workspace); after != before {
				t.Fatal("lookup mutated retained history")
			}
		})
	}
}

func TestTransitionResumeLookupBeforeLaunch(t *testing.T) {
	f, c, public, _ := transitionProtectedPreparationFixture(t)
	if _, found, e := f.LookupTransitionResume(context.Background(), c, public); e != nil || found {
		t.Fatal("unlaunched lookup", found, e)
	}
}
