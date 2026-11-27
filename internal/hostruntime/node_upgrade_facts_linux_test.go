//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUpgradeFactDeleteAfterHelperChange pins the node half of §1.4.5 of
// docs/design/node-service-upgrade.md (slice U0). A new helper process loads the same
// smoke profile from disk; it has no other identity in the delete path. So a
// stopped machine retained across a helper-only change is still deleted by the new
// helper. A changed smoke profile (here the kernel pin) refuses the delete with
// ErrProfileConflict and keeps the retained disks.
func TestUpgradeFactDeleteAfterHelperChange(t *testing.T) {
	for _, kind := range []string{"helper_only", "profile_changed"} {
		t.Run(kind, func(t *testing.T) {
			old, r, work := deletionFixture(t)
			p := old.p
			if kind == "profile_changed" {
				p.Kernel.SHA256 = strings.Repeat("b", 64)
			}
			// The upgraded helper: a fresh manager over the same workspace.
			next := &PersistentManager{ctx: context.Background(), p: p}
			id := strings.Repeat("d", 32)
			receipt, e := next.Delete(context.Background(), testID, r.CommandSHA256, id)
			if kind == "helper_only" {
				if e != nil || !receipt.Valid() || receipt.ProfileSHA256 != r.ProfileSHA256 {
					t.Fatal("delete after a helper-only change", receipt, e)
				}
				if _, e = os.Lstat(work); !os.IsNotExist(e) {
					t.Fatal("retained disks not removed", e)
				}
				return
			}
			if !errors.Is(e, ErrProfileConflict) {
				t.Fatal("delete after a profile change", e)
			}
			if _, e = os.Lstat(filepath.Join(work, "jails", "firecracker", testID, "root", "data.ext4")); e != nil {
				t.Fatal("refused delete removed retained disks", e)
			}
			if _, e = os.Lstat(filepath.Join(old.p.Workspace, "persistent-deletions", testID+".intent.json")); !os.IsNotExist(e) {
				t.Fatal("refused delete wrote an intent", e)
			}
		})
	}
}
