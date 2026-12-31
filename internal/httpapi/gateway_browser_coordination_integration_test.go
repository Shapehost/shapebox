//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/a2lab"
	"github.com/shapehost/shapebox/internal/auth"
)

// The CLI double exposes no way to retry a write. Exercise both lost
// replies and conflicting evidence without a browser or database.
func TestA2MembershipCoordination(t *testing.T) {
	for _, tc := range []struct {
		name                string
		removed, restored   bool
		removeOK, restoreOK bool
		writes              int
	}{
		{"verified", true, true, true, true, 2},
		{"truncated", false, false, false, false, 0},
		{"wrong_role", false, false, false, false, 0},
		{"cancel_before", false, false, false, false, 0},
		{"cancel_after_remove", true, true, false, true, 2},
		{"lost_remove_reply", true, true, false, true, 2},
		{"missing_remove_proof", false, false, false, false, 1},
		{"wrong_user", false, false, false, false, 1},
		{"duplicate_field", false, false, false, false, 1},
		{"stale_remove", false, false, false, false, 1},
		{"changed_receipt", true, false, true, false, 1},
		{"member_returned", true, false, true, false, 1},
		{"other_member_changed", true, false, true, false, 1},
		{"lost_set_reply", true, true, true, false, 2},
		{"missing_set_proof", true, false, true, false, 2},
		{"wrong_final_role", true, false, true, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			id := func(ch string) string { return strings.Repeat(ch, 32) }
			target := a2lab.Target{Project: id("a"), User: id("b"), Role: "operator", RemoveName: id("c"), RestoreName: id("d")}
			owner := auth.ProvisionEntry{ID: id("1"), Role: "owner"}
			current := target.Role
			if tc.name == "wrong_role" {
				current = "viewer"
			}
			if tc.name == "cancel_before" {
				cancel()
			}
			var writes, lookups, calls int
			var last auth.ProvisionReceipt
			committed := func(_ context.Context, _ string, _ string, _ auth.ProvisionSpec) auth.ProvisionReceipt {
				return last
			}
			cli := func(check context.Context, cmd string, raw []byte, args ...string) ([]byte, error) {
				calls++
				if check.Err() != nil {
					t.Fatal("command issued after cancellation")
				}
				if cmd == "project-members" {
					if len(raw) != 0 || !slices.Equal(args, []string{"--project", target.Project}) {
						t.Fatal("incorrect inventory scope")
					}
					list := auth.ProvisionInventory{Entries: []auth.ProvisionEntry{owner}, Truncated: tc.name == "truncated"}
					if current != "" {
						list.Entries = append(list.Entries, auth.ProvisionEntry{ID: target.User, Role: current})
					}
					return json.Marshal(list)
				}
				op := strings.TrimSuffix(cmd, "-receipt")
				name, spec, action := target.RemoveName, auth.ProvisionSpec{ExpectedRole: "operator"}, "member.remove"
				if op == "member-set" {
					name, spec, action = target.RestoreName, auth.ProvisionSpec{ExpectedRole: "absent", Role: target.Role}, "member.set"
				} else if op != "member-remove" {
					t.Fatal("unexpected command")
				}
				want, _ := json.Marshal(spec)
				if !bytes.Equal(raw, want) || !slices.Equal(args, []string{"--request", name, "--project", target.Project, "--user", target.User, "--spec-stdin"}) {
					t.Fatal("command or receipt was rebound")
				}
				if cmd != op {
					lookups++
					if action != last.Action {
						t.Fatal("lookup without matching write")
					}
					r := last
					switch {
					case tc.name == "missing_remove_proof" && op == "member-remove", tc.name == "missing_set_proof" && op == "member-set":
						return nil, context.DeadlineExceeded
					case tc.name == "wrong_user":
						r.UserID = id("9")
					case tc.name == "duplicate_field":
						b, _ := json.Marshal(r)
						return append([]byte(`{"role":"viewer","role":"",`), b[1:]...), nil
					case tc.name == "changed_receipt" && lookups == 2:
						r.ID = id("9")
					}
					return json.Marshal(r)
				}
				writes++
				last = auth.ProvisionReceipt{ID: id("2"), Action: action, ProjectID: target.Project, UserID: target.User, Role: spec.Role, CreatedAt: time.Now().UTC()}
				if op == "member-remove" {
					if writes != 1 || current != target.Role {
						t.Fatal("repeated or unauthorized removal")
					}
					current = ""
					switch tc.name {
					case "cancel_after_remove":
						cancel()
					case "lost_remove_reply":
						return nil, context.DeadlineExceeded
					case "stale_remove":
						last.CreatedAt = last.CreatedAt.Add(-time.Hour)
					}
				} else {
					if writes != 2 || current != "" || lookups != 2 {
						t.Fatal("restoration without fresh proof")
					}
					last.ID, current = id("3"), target.Role
					switch tc.name {
					case "lost_set_reply":
						return nil, context.DeadlineExceeded
					case "wrong_final_role":
						current = "viewer"
					}
				}
				return json.Marshal(last)
			}
			m := a2lab.NewFixture(target, cli, committed)
			_, _, ok := m.Remove(ctx, 10)
			if ok != tc.removeOK || m.Removed() != tc.removed {
				t.Fatal("incorrect removal outcome")
			}
			switch tc.name {
			case "member_returned":
				current = "viewer"
			case "other_member_changed":
				owner.Email = "changed@example.test"
			}
			if m.Restore(t.Context()) != tc.restoreOK || m.Restored() != tc.restored || writes != tc.writes {
				t.Fatal("incorrect restoration outcome")
			}
			before := calls
			if _, _, ok := m.Remove(t.Context(), 10); ok || m.Restore(t.Context()) || calls != before {
				t.Fatal("spent cycle attempted another operation")
			}
		})
	}
}
