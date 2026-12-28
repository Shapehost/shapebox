//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPublishColdSuccessor(t *testing.T) {
	a := challengeAnchorFixture(t)
	for _, name := range []string{
		"exact", "occupied", "unsafe_parent", "shared_key", "gap", "expired",
		"early_refusal", "late_refusal", "cancel", "late_cancel", "race_create",
		"exchange", "rewrite", "mode", "parent_exchange",
	} {
		t.Run(name, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			base, err := filepath.EvalSymlinks(t.TempDir())
			check(err)
			dir := filepath.Join(base, "private")
			check(os.Mkdir(dir, 0700))
			path := filepath.Join(dir, "successor")
			r := coldSuccessorRecord{a.Pins, a.Expected, a.ResponseKey, a.Witness}
			raw, err := encodeColdSuccessorRecord(r.Pins, r.Observation, r.Key, r.Witness)
			check(err)
			other := []byte("prior evidence")
			wantCalls := 0
			var want []byte
			switch name {
			case "occupied":
				check(os.WriteFile(path, other, 0600))
				want = other
			case "unsafe_parent":
				check(os.Chmod(dir, 0755))
			case "shared_key":
				r.Key = r.Witness
			case "gap":
				r.Observation.Successor.Seq++
			case "expired":
				r.Observation.IssuedAt -= 600
				r.Observation.ExpiresAt -= 600
			case "early_refusal", "cancel":
				wantCalls = 1
			case "race_create":
				wantCalls, want = 1, other
			default:
				wantCalls, want = 2, raw
			}
			calls := 0
			pin, err := r.publish(ctx, path, func(step context.Context) error {
				calls++
				if !pairedCustodyLive(step) {
					t.Fatal("unbounded or expired comparison")
				}
				if calls == 1 {
					if _, err := os.Lstat(path); !os.IsNotExist(err) {
						t.Fatal("created before approval")
					}
					switch name {
					case "cancel":
						cancel()
					case "early_refusal":
						return ErrConflict
					case "race_create":
						check(os.WriteFile(path, other, 0600))
					}
					return nil
				}
				got, err := os.ReadFile(path)
				check(err)
				if !bytes.Equal(got, raw) {
					t.Fatal("incomplete record before final comparison")
				}
				switch name {
				case "late_refusal":
					return ErrConflict
				case "late_cancel":
					cancel()
				case "exchange":
					check(os.WriteFile(path+".new", raw, 0600))
					check(os.Rename(path+".new", path))
				case "rewrite":
					want = bytes.Clone(raw)
					want[len(want)-1] ^= 1
					check(os.WriteFile(path, want, 0600))
				case "mode":
					check(os.Chmod(path, 0644))
				case "parent_exchange":
					check(os.Rename(dir, dir+".held"))
					check(os.Mkdir(dir, 0700))
					check(os.WriteFile(path, raw, 0600))
				}
				return nil
			})
			if calls != wantCalls {
				t.Fatal("unexpected comparison count", calls)
			}
			if name == "exact" {
				if err != nil || pin != sha256.Sum256(raw) {
					t.Fatal("missing durable digest", err)
				}
				info, err := os.Lstat(path)
				check(err)
				if info.Mode() != 0600 {
					t.Fatal("unexpected record mode")
				}
			} else if err != ErrConflict || pin != [32]byte{} {
				t.Fatal("released unverified digest", err)
			}
			got, err := os.ReadFile(path)
			if want == nil {
				if !os.IsNotExist(err) {
					t.Fatal("unexpected retained file", err)
				}
			} else if err != nil || !bytes.Equal(got, want) {
				t.Fatal("changed retained evidence", err)
			}
		})
	}
}
