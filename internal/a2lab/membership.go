//go:build integration

// Package a2lab coordinates a single disposable membership test through
// the authenticated administrator CLI. Never link it into a release.
package a2lab

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
)

var idPattern = regexp.MustCompile("^[0-9a-f]{32}$")

// Target and the request names are selected before contacting the browser.
type Target struct {
	Project, User, Role, RemoveName, RestoreName string
}

// Command runs the pinned administrator CLI with a private authenticated profile.
type Command func(context.Context, string, []byte, ...string) ([]byte, error)

// Committed adds an independent database check in the loopback integration
// fixture. A missing CLI receipt cannot be replaced by this check.
type Committed func(context.Context, string, string, auth.ProvisionSpec) auth.ProvisionReceipt

// Cycle is synchronous. Only one caller can own it. Its target stays fixed
// through the separate bounded cleanup, even after a lost response.
type Cycle struct {
	target         Target
	cli            Command
	committed      Committed
	before, absent []auth.ProvisionEntry
	removal        auth.ProvisionReceipt
	restoration    auth.ProvisionReceipt
	attempted      bool
	restoring      bool
}

// New uses the administrator CLI for both mutations and receipt lookups.
func New(target Target, cli Command) *Cycle {
	return &Cycle{target: target, cli: cli}
}

// NewFixture also checks the stored operation directly. CI requires both proofs.
func NewFixture(target Target, cli Command, committed Committed) *Cycle {
	if committed == nil {
		return &Cycle{}
	}
	return &Cycle{target: target, cli: cli, committed: committed}
}

// Removed reports whether a matching receipt and full absence were verified.
func (m *Cycle) Removed() bool { return m.removal.ID != "" }

// Restored reports confirmed inventory recovery, even if a command reply was lost.
func (m *Cycle) Restored() bool { return m.restoration.ID != "" }

// Receipts returns only the independently confirmed operations. A zero value
// is inconclusive, including when a mutation's lookup could not be completed.
func (m *Cycle) Receipts() (auth.ProvisionReceipt, auth.ProvisionReceipt) {
	return m.removal, m.restoration
}

// These two CLI replies have fixed encodings. Reject ambiguous fields,
// incomplete inventories and additional output. Never log the input.
func decodeReply(raw []byte, dst any) bool {
	if json.Unmarshal(raw, dst) != nil {
		return false
	}
	want, err := json.Marshal(dst)
	return err == nil && bytes.Equal(bytes.TrimSpace(raw), want)
}

func (m *Cycle) members(ctx context.Context) []auth.ProvisionEntry {
	if ctx.Err() != nil {
		return nil
	}
	out, err := m.cli(ctx, "project-members", nil, "--project", m.target.Project)
	var list auth.ProvisionInventory
	if err != nil || ctx.Err() != nil || !decodeReply(out, &list) || list.Truncated || len(list.Entries) > 256 {
		return nil
	}
	var previous string
	owner := false
	for _, entry := range list.Entries {
		if !idPattern.MatchString(entry.ID) || entry.ID <= previous {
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

func (m *Cycle) command(ctx context.Context, cmd string) (auth.ProvisionReceipt, bool) {
	action, name := "member.remove", m.target.RemoveName
	spec := auth.ProvisionSpec{ExpectedRole: auth.ExpectedRole(m.target.Role)}
	switch cmd {
	case "member-remove", "member-remove-receipt":
	case "member-set", "member-set-receipt":
		action, name = "member.set", m.target.RestoreName
		spec = auth.ProvisionSpec{Role: m.target.Role, ExpectedRole: "absent"}
	default:
		return auth.ProvisionReceipt{}, false
	}
	input, err := json.Marshal(spec)
	if err != nil || ctx.Err() != nil {
		return auth.ProvisionReceipt{}, false
	}
	out, err := m.cli(ctx, cmd, input, "--request", name, "--project", m.target.Project, "--user", m.target.User, "--spec-stdin")
	var r auth.ProvisionReceipt
	if err != nil || ctx.Err() != nil || !decodeReply(out, &r) || !idPattern.MatchString(r.ID) || r.CreatedAt.IsZero() ||
		r.ProjectID != m.target.Project || r.UserID != m.target.User || r.Action != action || r.Role != spec.Role {
		return auth.ProvisionReceipt{}, false
	}
	// The separate database assertion belongs only to the loopback test.
	// It cannot supply a missing or malformed CLI lookup.
	if strings.HasSuffix(cmd, "-receipt") && m.committed != nil && (r != m.committed(ctx, action, name, spec) || ctx.Err() != nil) {
		return auth.ProvisionReceipt{}, false
	}
	return r, true
}

// Remove starts one attempt. A missing reply can never pass the observation. A matching
// read-only receipt and exact current inventory may still permit cleanup.
func (m *Cycle) Remove(ctx context.Context, skew int64) (auth.ProvisionReceipt, int64, bool) {
	if m.attempted {
		return auth.ProvisionReceipt{}, 0, false
	}
	m.attempted = true
	if m.cli == nil || ctx == nil || ctx.Err() != nil || skew < 0 || skew > 1000 ||
		(m.target.Role != "operator" && m.target.Role != "viewer") || !idPattern.MatchString(m.target.Project) || !idPattern.MatchString(m.target.User) ||
		!idPattern.MatchString(m.target.RemoveName) || !idPattern.MatchString(m.target.RestoreName) || m.target.RemoveName == m.target.RestoreName || m.target.Project == m.target.User {
		return auth.ProvisionReceipt{}, 0, false
	}
	m.before = m.members(ctx)
	i := slices.IndexFunc(m.before, func(e auth.ProvisionEntry) bool { return e.ID == m.target.User })
	if i < 0 || m.before[i].Disabled || m.before[i].PlatformAdmin || m.before[i].Role != m.target.Role {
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

// Restore checks the original receipt and exact inventory again before changing a role.
func (m *Cycle) Restore(ctx context.Context) bool {
	if m.restoring || m.removal.ID == "" || ctx == nil {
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
	m.restoration = r
	return acknowledged && reply == r
}
