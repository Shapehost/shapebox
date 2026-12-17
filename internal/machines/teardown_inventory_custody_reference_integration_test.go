//go:build integration

package machines

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestJointCustodyReferenceDuringRead(t *testing.T) {
	plan, generation := strings.Repeat("a", 64), strings.Repeat("b", 64)
	obs := teardownproof.PairedRevalidation{
		Actor: "admin", SecondAdmin: "second", NodeID: "node", InstallPlanSHA256: plan, GenerationSHA256: generation,
		Challenge: plan, ExportSHA256: generation, ApprovalSHA256: plan, QualificationChallengeID: plan[:32],
		QualificationReceiptSHA256: generation, Snapshot: 1, IssuedAt: 1, ExpiresAt: 301, InventoryKey: [32]byte{2},
		Successor: teardownproof.AssignmentAnchor{NodeID: "node", InstallPlanSHA256: plan, GenerationSHA256: generation, Seq: 2, Hash: [32]byte{1}},
	}
	record, commitment := [32]byte{3}, [32]byte{4}
	for _, name := range []string{
		"stable", "identical replacement", "in-place change", "reference mode",
		"reference directory mode", "custody directory mode", "cancel",
		"initial reference directory mode", "initial custody directory mode", "initial cancel",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := writeJointCustody(t, ctx, obs, record, commitment)
			data, err := os.ReadFile(c.Reference)
			if err != nil {
				t.Fatal(err)
			}
			change := func(action string) {
				t.Helper()
				var err error
				switch action {
				case "stable":
					return
				case "identical replacement":
					// Preserve the pinned bytes and mode while changing only the inode.
					replacement := c.Reference + ".new"
					if err := os.WriteFile(replacement, data, 0600); err != nil {
						t.Fatal(err)
					}
					err = os.Rename(replacement, c.Reference)
				case "in-place change":
					data[len(data)-1] ^= 1
					err = os.WriteFile(c.Reference, data, 0600)
				case "reference mode":
					err = os.Chmod(c.Reference, 0640)
				case "reference directory mode":
					err = os.Chmod(filepath.Dir(c.Reference), 0750)
				case "custody directory mode":
					err = os.Chmod(filepath.Dir(c.Path), 0701)
				case "cancel":
					cancel()
				default:
					t.Fatal("unknown custody change")
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			action, initial := strings.CutPrefix(name, "initial ")
			if initial {
				change(action)
			}
			calls := 0
			got, pin, err := c.readWithHook(ctx, func() {
				calls++
				if initial {
					t.Fatal("verified custody with invalid initial conditions")
				}
				change(action)
			})
			if !initial && calls != 1 {
				t.Fatalf("expected one verification hook call, got %d", calls)
			}
			if name == "stable" {
				if err != nil || got != record || pin != commitment {
					t.Fatal("stable custody reference refused", err)
				}
				return
			}
			if err != ErrConflict || got != [32]byte{} || pin != [32]byte{} {
				t.Fatal("custody refusal must return only a conflict and two zero values", err)
			}
		})
	}
}
