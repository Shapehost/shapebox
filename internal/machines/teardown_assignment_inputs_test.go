//go:build unix

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAssignmentInputs(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	tip, rows, _, _ := assignmentAuthorityFixture(t)
	retained := tip
	retained.Seq, retained.Hash = 1, [32]byte(rows[0].RowHash)
	for _, name := range []string{
		"stable", "missing", "noncanonical", "extra", "wrong_digest", "wrong_pin", "wrong_witness",
		"inventory_overlap", "execution_overlap", "shared_roles", "rollback", "symlink", "hardlink",
		"unsafe_file", "unsafe_parent", "canceled", "late_cancel", "late_exchange", "late_parent",
		"late_rewrite", "late_mode",
	} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			snapshot, err := encodeAssignmentSnapshot(ctx, tip, rows)
			must(err)
			pins := assignmentWitnessPins{
				Retained: retained, Latest: tip, Inventory: [32]byte{1}, Execution: [32]byte{2},
				Witness: [32]byte(pub), Digest: sha256.Sum256(snapshot),
			}
			switch name {
			case "wrong_digest":
				pins.Digest[0] ^= 1
			case "wrong_witness":
				pins.Witness[0] ^= 1
			case "inventory_overlap":
				pins.Inventory = pins.Witness
			case "execution_overlap":
				pins.Execution = pins.Witness
			case "shared_roles":
				pins.Execution = pins.Inventory
			}
			raw := assignmentJSON(t, pins)
			switch name {
			case "noncanonical":
				raw = append(raw, '\n')
			case "extra":
				raw = append(raw[:len(raw)-1], `,"unknown":true}`...)
			}
			pin := sha256.Sum256(raw)
			switch name {
			case "wrong_pin":
				pin[0] ^= 1
			case "rollback":
				// Replace both files with a consistent older pair. Only the
				// digest held outside these files still identifies the latest tip.
				pins.Latest.Seq, pins.Latest.Hash = 2, [32]byte(rows[1].RowHash)
				snapshot, err = encodeAssignmentSnapshot(ctx, pins.Latest, rows[:2])
				must(err)
				pins.Digest = sha256.Sum256(snapshot)
				raw = assignmentJSON(t, pins)
			}
			// A pins directory exchange must fail independently of the
			// descriptor and directory checks on the snapshot.
			root, err := filepath.EvalSymlinks(t.TempDir())
			must(err)
			history := filepath.Join(root, "history")
			must(os.Mkdir(history, 0700))
			dir := filepath.Join(root, "private")
			must(os.Mkdir(dir, 0700))
			snapshotPath := filepath.Join(history, "snapshot")
			path := filepath.Join(dir, "pins")
			must(os.WriteFile(snapshotPath, snapshot, 0600))
			must(os.WriteFile(path, raw, 0600))
			switch name {
			case "missing":
				must(os.Remove(path))
			case "symlink":
				must(os.Rename(path, path+".old"))
				must(os.Symlink(path+".old", path))
			case "hardlink":
				must(os.Link(path, path+".copy"))
			case "unsafe_file":
				must(os.Chmod(path, 0644))
			case "unsafe_parent":
				must(os.Chmod(dir, 0755))
			case "canceled":
				cancel()
			}
			calls := 0
			sign := func(step context.Context, msg []byte) ([]byte, error) {
				calls++
				if calls != 1 || step.Err() != nil {
					t.Fatal("unexpected signing call", calls)
				}
				sig := ed25519.Sign(key, msg)
				switch name {
				case "late_cancel":
					cancel()
				case "late_exchange":
					must(os.WriteFile(path+".new", raw, 0600))
					must(os.Rename(path+".new", path))
				case "late_parent":
					must(os.Rename(dir, dir+".old"))
					must(os.Mkdir(dir, 0700))
					must(os.WriteFile(path, raw, 0600))
				case "late_rewrite":
					pins.Inventory[0] = 3
					must(os.WriteFile(path, assignmentJSON(t, pins), 0600))
				case "late_mode":
					must(os.Chmod(path, 0644))
				}
				return sig, nil
			}
			nonce := [32]byte{7}
			got, sig, err := replyAssignmentInputs(ctx, snapshotPath, path, pin, sign, tip.NodeID, nonce)
			if name == "stable" {
				msg := append([]byte(assignmentHeadDomain), nonce[:]...)
				if err != nil || got != tip || calls != 1 || !ed25519.Verify(pub, append(msg, assignmentJSON(t, tip)...), sig) {
					t.Fatal("unverified witness reply", calls, err)
				}
				return
			}
			want := 0
			if strings.HasPrefix(name, "late_") || name == "wrong_witness" {
				want = 1
			}
			if err != ErrConflict || got != (teardownAssignmentAnchor{}) || sig != nil || calls != want {
				t.Fatal("unsafe witness reply", calls, want, err)
			}
		})
	}
}
