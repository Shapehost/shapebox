//go:build unix && integration

package machines

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func TestCustomerPreviewFile(t *testing.T) {
	s, db, ctx, _, _, _ := execStoreFixture(t)
	authority, a, b, receipt, _ := verifiedStreamBinding(t, s, db, ctx)
	scope := previeworigin.CustomerScope{Installation: a.Installation, Project: execProject, Binding: b.BindingID, Generation: uint64(b.Generation), Origin: a.Origin}
	raw, err := json.Marshal(customerPreviewRecord{Version: 1, Assignment: a, BindingID: b.BindingID, Receipt: receipt})
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(raw)
	setup := func(t *testing.T) (string, string) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "review")
		path := filepath.Join(dir, "customer.json")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return dir, path
	}
	load := func(path string, digest [32]byte, source customerAuthority) (*CustomerPreview, error) {
		return s.loadCustomerPreviewFile(ctx, scope, a.Dashboard, a.Shared, source, path, digest)
	}
	t.Run("reload", func(t *testing.T) {
		_, path := setup(t)
		seen := make(map[[32]byte]bool)
		source := authority
		source.Fetch = func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
			if seen[nonce] || nonce == ([32]byte{}) {
				t.Fatal("missing or reused approval challenge")
			}
			seen[nonce] = true
			return authority.Fetch(check, nonce)
		}
		for i := 1; i <= 2; i++ {
			got, err := load(path, pin, source)
			if err != nil || !got.UsesStore(s) || got.proof.reservation != b || got.proof.receipt != receipt || got.proof.assignment.commitment(b.BindingID) != a.commitment(b.BindingID) || len(seen) != i {
				t.Fatalf("load %d lost binding or fresh approval: %v", i, err)
			}
		}
	})
	for _, change := range []string{"wrong pin", "file permissions", "directory permissions", "symlink", "hardlink", "oversize",
		"replace file", "replace directory", "chmod file during approval", "chmod directory during approval"} {
		t.Run(change, func(t *testing.T) {
			dir, path := setup(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			digest := pin
			switch change {
			case "wrong pin":
				digest[0] ^= 1
			case "file permissions":
				must(os.Chmod(path, 0640))
			case "directory permissions":
				must(os.Chmod(dir, 0750))
			case "symlink":
				must(os.Rename(path, path+".held"))
				must(os.Symlink(path+".held", path))
			case "hardlink":
				must(os.Link(path, path+".link"))
			case "oversize":
				large := make([]byte, guestpreview.MaxEnvelopeBytes+1)
				copy(large, raw)
				must(os.WriteFile(path, large, 0600))
				digest = sha256.Sum256(large)
			}
			duringApproval := change == "replace file" || change == "replace directory" ||
				change == "chmod file during approval" || change == "chmod directory during approval"
			changed := false
			source := authority
			source.Fetch = func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
				if !duringApproval || changed {
					t.Fatal("unexpected operator lookup")
				}
				decision, sig, err := authority.Fetch(check, nonce)
				must(err)
				if len(sig) == 0 {
					t.Fatal("missing operator signature")
				}
				switch change {
				case "chmod file during approval":
					must(os.Chmod(path, 0640))
				case "chmod directory during approval":
					must(os.Chmod(dir, 0750))
				case "replace file":
					must(os.Rename(path, path+".held"))
					must(os.WriteFile(path, raw, 0600))
				case "replace directory":
					// Keep the original file inode and bytes under a new parent.
					must(os.Rename(dir, dir+".held"))
					must(os.Mkdir(dir, 0700))
					must(os.Rename(filepath.Join(dir+".held", filepath.Base(path)), path))
				}
				changed = true
				return decision, sig, nil
			}
			if got, err := load(path, digest, source); got != nil || !errors.Is(err, ErrConflict) || changed != duringApproval || ctx.Err() != nil {
				t.Fatal("expected refusal at the recorded custody change", err, changed)
			}
			if changed {
				// Restore private permissions before a separate, freshly approved load.
				switch change {
				case "chmod file during approval":
					must(os.Chmod(path, 0600))
				case "chmod directory during approval":
					must(os.Chmod(dir, 0700))
				}
				if got, err := load(path, pin, authority); err != nil || !got.UsesStore(s) {
					t.Fatal("fresh load after custody change", err)
				}
			}
		})
	}
}
