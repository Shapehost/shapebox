//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
)

var a2CoordinatorID = regexp.MustCompile("^[0-9a-f]{32}$")

// One synchronous cycle per disposable browser fixture. Neither the browser
// nor any external input selects an administrator, command, target or role.
type a2Membership struct {
	project, user, role     string
	removeName, restoreName string
	cli                     func(context.Context, string, []byte, ...string) ([]byte, error)
	committed               func(context.Context, string, string, auth.ProvisionSpec) auth.ProvisionReceipt

	before, absent []auth.ProvisionEntry
	removal        auth.ProvisionReceipt
	attempted      bool
	restoring      bool
	restored       bool
}

// These two CLI replies have fixed encodings. Reject ambiguous fields,
// incomplete inventories and additional output. Never log the input.
func a2Reply(raw []byte, dst any) bool {
	if json.Unmarshal(raw, dst) != nil {
		return false
	}
	want, err := json.Marshal(dst)
	return err == nil && bytes.Equal(bytes.TrimSpace(raw), want)
}

func (m *a2Membership) members(ctx context.Context) []auth.ProvisionEntry {
	if ctx.Err() != nil {
		return nil
	}
	out, err := m.cli(ctx, "project-members", nil, "--project", m.project)
	var list auth.ProvisionInventory
	if err != nil || ctx.Err() != nil || !a2Reply(out, &list) || list.Truncated || len(list.Entries) > 256 {
		return nil
	}
	var previous string
	owner := false
	for _, entry := range list.Entries {
		if !a2CoordinatorID.MatchString(entry.ID) || entry.ID <= previous {
			return nil
		}
		previous = entry.ID
		if entry.Role == "owner" && !entry.Disabled {
			owner = true
		}
	}
	if !owner {
		return nil
	}
	return list.Entries
}

func (m *a2Membership) command(ctx context.Context, cmd string) (auth.ProvisionReceipt, bool) {
	action, name := "member.remove", m.removeName
	spec := auth.ProvisionSpec{ExpectedRole: auth.ExpectedRole(m.role)}
	switch cmd {
	case "member-remove", "member-remove-receipt":
	case "member-set", "member-set-receipt":
		action, name = "member.set", m.restoreName
		spec = auth.ProvisionSpec{Role: m.role, ExpectedRole: "absent"}
	default:
		return auth.ProvisionReceipt{}, false
	}
	input, err := json.Marshal(spec)
	if err != nil || ctx.Err() != nil {
		return auth.ProvisionReceipt{}, false
	}
	out, err := m.cli(ctx, cmd, input, "--request", name, "--project", m.project, "--user", m.user, "--spec-stdin")
	var r auth.ProvisionReceipt
	if err != nil || ctx.Err() != nil || !a2Reply(out, &r) || !a2CoordinatorID.MatchString(r.ID) || r.CreatedAt.IsZero() ||
		r.ProjectID != m.project || r.UserID != m.user || r.Action != action || r.Role != spec.Role {
		return auth.ProvisionReceipt{}, false
	}
	// The separate database assertion belongs only to the loopback test.
	// It cannot supply a missing or malformed CLI lookup.
	if strings.HasSuffix(cmd, "-receipt") && (r != m.committed(ctx, action, name, spec) || ctx.Err() != nil) {
		return auth.ProvisionReceipt{}, false
	}
	return r, true
}

// A missing mutation reply can never pass the observation. A matching
// read-only receipt and exact current inventory may still permit cleanup.
func (m *a2Membership) remove(ctx context.Context, skew int64) (auth.ProvisionReceipt, int64, bool) {
	if m.attempted {
		return auth.ProvisionReceipt{}, 0, false
	}
	m.attempted = true
	if ctx.Err() != nil || skew < 0 || skew > 1000 ||
		(m.role != "operator" && m.role != "viewer") || !a2CoordinatorID.MatchString(m.project) || !a2CoordinatorID.MatchString(m.user) ||
		!a2CoordinatorID.MatchString(m.removeName) || !a2CoordinatorID.MatchString(m.restoreName) || m.removeName == m.restoreName {
		return auth.ProvisionReceipt{}, 0, false
	}
	m.before = m.members(ctx)
	i := slices.IndexFunc(m.before, func(e auth.ProvisionEntry) bool { return e.ID == m.user })
	if i < 0 || m.before[i].Disabled || m.before[i].PlatformAdmin || m.before[i].Role != m.role {
		return auth.ProvisionReceipt{}, 0, false
	}
	m.absent = slices.Delete(slices.Clone(m.before), i, i+1)
	invoked := time.Now().UnixMilli()
	reply, acknowledged := m.command(ctx, "member-remove")
	check, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, ok := m.command(check, "member-remove-receipt")
	if !ok || r.CreatedAt.UnixMilli() < invoked-skew || r.CreatedAt.UnixMilli() > time.Now().UnixMilli()+skew ||
		!slices.Equal(m.members(check), m.absent) {
		return auth.ProvisionReceipt{}, invoked, false
	}
	m.removal = r
	return r, invoked, acknowledged && reply == r && ctx.Err() == nil
}

func (m *a2Membership) restore(ctx context.Context) bool {
	if m.restoring || m.removal.ID == "" {
		return false
	}
	m.restoring = true
	removed, ok := m.command(ctx, "member-remove-receipt")
	if !ok || removed != m.removal || !slices.Equal(m.members(ctx), m.absent) {
		return false
	}
	reply, acknowledged := m.command(ctx, "member-set")
	r, ok := m.command(ctx, "member-set-receipt")
	if !ok || r.ID == removed.ID || r.CreatedAt.Before(removed.CreatedAt) || !slices.Equal(m.members(ctx), m.before) {
		return false
	}
	m.restored = true
	return acknowledged && reply == r
}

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
			m := a2Membership{project: id("a"), user: id("b"), role: "operator", removeName: id("c"), restoreName: id("d")}
			owner := auth.ProvisionEntry{ID: id("1"), Role: "owner"}
			current := m.role
			if tc.name == "wrong_role" {
				current = "viewer"
			}
			if tc.name == "cancel_before" {
				cancel()
			}
			var writes, lookups, calls int
			var last auth.ProvisionReceipt
			m.committed = func(_ context.Context, _ string, _ string, _ auth.ProvisionSpec) auth.ProvisionReceipt {
				return last
			}
			m.cli = func(check context.Context, cmd string, raw []byte, args ...string) ([]byte, error) {
				calls++
				if check.Err() != nil {
					t.Fatal("command issued after cancellation")
				}
				if cmd == "project-members" {
					if len(raw) != 0 || !slices.Equal(args, []string{"--project", m.project}) {
						t.Fatal("incorrect inventory scope")
					}
					list := auth.ProvisionInventory{Entries: []auth.ProvisionEntry{owner}, Truncated: tc.name == "truncated"}
					if current != "" {
						list.Entries = append(list.Entries, auth.ProvisionEntry{ID: m.user, Role: current})
					}
					return json.Marshal(list)
				}
				op := strings.TrimSuffix(cmd, "-receipt")
				name, spec, action := m.removeName, auth.ProvisionSpec{ExpectedRole: "operator"}, "member.remove"
				if op == "member-set" {
					name, spec, action = m.restoreName, auth.ProvisionSpec{ExpectedRole: "absent", Role: m.role}, "member.set"
				} else if op != "member-remove" {
					t.Fatal("unexpected command")
				}
				want, _ := json.Marshal(spec)
				if !bytes.Equal(raw, want) || !slices.Equal(args, []string{"--request", name, "--project", m.project, "--user", m.user, "--spec-stdin"}) {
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
				last = auth.ProvisionReceipt{ID: id("2"), Action: action, ProjectID: m.project, UserID: m.user, Role: spec.Role, CreatedAt: time.Now().UTC()}
				if op == "member-remove" {
					if writes != 1 || current != m.role {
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
					last.ID, current = id("3"), m.role
					switch tc.name {
					case "lost_set_reply":
						return nil, context.DeadlineExceeded
					case "wrong_final_role":
						current = "viewer"
					}
				}
				return json.Marshal(last)
			}
			_, _, ok := m.remove(ctx, 10)
			if ok != tc.removeOK || (m.removal.ID != "") != tc.removed {
				t.Fatal("incorrect removal outcome")
			}
			switch tc.name {
			case "member_returned":
				current = "viewer"
			case "other_member_changed":
				owner.Email = "changed@example.test"
			}
			if m.restore(t.Context()) != tc.restoreOK || m.restored != tc.restored || writes != tc.writes {
				t.Fatal("incorrect restoration outcome")
			}
			before := calls
			if _, _, ok := m.remove(t.Context(), 10); ok || m.restore(t.Context()) || calls != before {
				t.Fatal("spent cycle attempted another operation")
			}
		})
	}
}
