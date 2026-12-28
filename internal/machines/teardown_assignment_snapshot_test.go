//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

func TestAssignmentSnapshot(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	for _, name := range []string{
		"stable", "noncanonical", "changed_actor", "oversize", "invalid_row", "truncated_chain", "wrong_head", "wrong_node", "wrong_generation", "wrong_prefix",
		"rollback", "stale_digest", "truncated", "trailing", "symlink", "hardlink", "unsafe_parent", "unsafe_file",
		"observer", "zero_nonce", "canceled", "sign_failure", "wrong_signature", "late_cancel", "late_exchange",
		"late_parent", "late_rewrite", "late_mode",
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
			var rows []audit.Row
			last := make([]byte, 32)
			for i := 1; i <= 3; i++ {
				row := audit.Row{Schema: audit.Schema, Seq: int64(i), EventID: fmt.Sprintf("%032x", i),
					OccurredAt: time.Unix(int64(i), 0).UTC(), ActorKind: "user", ActorID: "admin",
					Action: "node.revoke", TargetKind: "node", TargetID: "other", Outcome: "succeeded",
					PrevHash: last, Details: []byte(`{"previous_state":"Validating"}`)}
				row.RowHash = audit.Hash(row, last)
				last = row.RowHash
				rows = append(rows, row)
			}
			pin := teardownAssignmentAnchor{NodeID: "node", InstallPlanSHA256: strings.Repeat("a", 64), GenerationSHA256: strings.Repeat("b", 64), Seq: 1, Hash: [32]byte(rows[0].RowHash)}
			tip := pin
			tip.Seq, tip.Hash = 3, [32]byte(rows[2].RowHash)
			switch name {
			case "invalid_row":
				rows[1].ActorID = "other"
			case "truncated_chain":
				rows = rows[:2]
			case "wrong_head":
				tip.Hash[0] ^= 1
			}
			raw, err := encodeAssignmentSnapshot(ctx, tip, rows)
			switch name {
			case "invalid_row", "truncated_chain", "wrong_head":
				if err != ErrConflict || len(raw) != 0 {
					t.Fatal("encoded an inconsistent assignment chain", err)
				}
				return
			}
			must(err)
			root, err := filepath.EvalSymlinks(t.TempDir())
			must(err)
			dir := filepath.Join(root, "private")
			must(os.Mkdir(dir, 0700))
			path := filepath.Join(dir, "snapshot")
			node, nonce := pin.NodeID, [32]byte{7}
			w := teardownAssignmentWitness{retained: pin, witness: [32]byte(pub), inventory: [32]byte{1}, execution: [32]byte{2}}
			// Recompute the file digest even for a shorter valid history or
			// malformed bytes. Neither can replace the independently retained tip.
			switch name {
			case "noncanonical", "changed_actor":
				lines := bytes.Split(raw, []byte{'\n'})
				if name == "noncanonical" {
					lines[3] = append([]byte(" "), lines[3]...)
				} else {
					if !bytes.Contains(lines[3], []byte("admin")) {
						t.Fatal("missing actor")
					}
					lines[3] = bytes.Replace(lines[3], []byte("admin"), []byte("other"), 1)
				}
				raw = bytes.Join(lines, []byte{'\n'})
			case "oversize":
				raw = append(raw, make([]byte, assignmentSnapshotLimit+1-len(raw))...)
			case "rollback":
				earlier := tip
				earlier.Seq, earlier.Hash = 2, [32]byte(rows[1].RowHash)
				raw, err = encodeAssignmentSnapshot(ctx, earlier, rows[:2])
				must(err)
			case "truncated":
				raw = raw[:len(raw)-1]
			case "trailing":
				raw = append(raw, '\n')
			}
			digest := sha256.Sum256(raw)
			must(os.WriteFile(path, raw, 0600))
			switch name {
			case "wrong_node":
				node = "other"
			case "wrong_generation":
				tip.GenerationSHA256 = strings.Repeat("c", 64)
			case "wrong_prefix":
				w.retained.Hash[0] ^= 1
			case "stale_digest":
				digest[0] ^= 1
			case "symlink":
				must(os.Rename(path, path+".old"))
				must(os.Symlink(path+".old", path))
			case "hardlink":
				must(os.Link(path, path+".copy"))
			case "unsafe_parent":
				must(os.Chmod(dir, 0755))
			case "unsafe_file":
				must(os.Chmod(path, 0644))
			case "observer":
				w.observe = func(context.Context) (teardownAssignmentAnchor, []audit.Row, error) {
					t.Fatal("consulted an injected observer")
					return tip, rows, nil
				}
			case "zero_nonce":
				nonce = [32]byte{}
			case "canceled":
				cancel()
			}
			calls := 0
			w.sign = func(step context.Context, msg []byte) ([]byte, error) {
				calls++
				if calls != 1 || step.Err() != nil {
					t.Fatal("unexpected signing call", calls)
				}
				sig := ed25519.Sign(key, msg)
				switch name {
				case "sign_failure":
					return sig, ErrConflict
				case "wrong_signature":
					sig[0] ^= 1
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
					must(os.Truncate(path, int64(len(raw)-1)))
				case "late_mode":
					must(os.Chmod(path, 0644))
				}
				return sig, nil
			}
			if name == "stable" {
				authority := teardownAssignmentAuthority{Retained: pin, Witness: pub,
					Fetch: func(c context.Context, id string, n [32]byte) (teardownAssignmentAnchor, []byte, error) {
						return w.replySnapshot(c, path, digest, tip, id, n)
					}}
				got, err := authority.current(ctx)
				if err != nil || got != tip || calls != 1 {
					t.Fatal("snapshot challenge failed", calls, err)
				}
				return
			}
			got, sig, err := w.replySnapshot(ctx, path, digest, tip, node, nonce)
			want := 0
			if strings.HasPrefix(name, "late_") || name == "sign_failure" || name == "wrong_signature" {
				want = 1
			}
			if err != ErrConflict || got != (teardownAssignmentAnchor{}) || sig != nil || calls != want {
				t.Fatal("unsafe snapshot response", calls, want, err)
			}
		})
	}
}
