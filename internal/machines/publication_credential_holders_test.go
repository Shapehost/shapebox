package machines

import (
	"strings"
	"testing"
	"time"
)

// The holder report status is derived in precedence order, and only a fresh
// report of the same identity and the recorded role is consistent.
func TestHolderReportStatus(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	backend := PublicationBackend{ID: "lab", ConfigSHA256: strings.Repeat("a", 64), Scope: "local"}
	fresh := now.Add(-PublicationCollectorReportStale)
	stale := fresh.Add(-time.Second)
	at := func(t time.Time) *time.Time { return &t }
	with := func(f func(*PublicationCredentialHolder)) PublicationCredentialHolder {
		b := backend
		h := PublicationCredentialHolder{Backend: backend, Role: PublicationRoleCollector, ReportedAt: at(fresh), ReportedBackend: &b, ReportedRole: PublicationRoleCollector}
		f(&h)
		return h
	}
	cases := map[string]struct {
		h    PublicationCredentialHolder
		want string
	}{
		"consistent at the staleness bound": {with(func(*PublicationCredentialHolder) {}), HolderReportConsistent},
		"revoked node first":                {with(func(h *PublicationCredentialHolder) { h.NodeRevoked = true; h.ReportedAt = nil }), HolderReportNodeRevoked},
		"never reported":                    {with(func(h *PublicationCredentialHolder) { h.ReportedAt = nil; h.ReportedBackend = nil }), HolderReportNotReporting},
		"stale":                             {with(func(h *PublicationCredentialHolder) { h.ReportedAt = at(stale); h.ReportedRole = "" }), HolderReportNotReporting},
		"no identity":                       {with(func(h *PublicationCredentialHolder) { h.ReportedBackend = nil; h.ReportedRole = "" }), HolderReportIdentityUnreported},
		"other id":                          {with(func(h *PublicationCredentialHolder) { h.ReportedBackend.ID = "other"; h.ReportedRole = "" }), HolderReportIdentityMismatch},
		"other config":                      {with(func(h *PublicationCredentialHolder) { h.ReportedBackend.ConfigSHA256 = strings.Repeat("b", 64) }), HolderReportIdentityMismatch},
		"other scope":                       {with(func(h *PublicationCredentialHolder) { h.ReportedBackend.Scope = "independent_unqualified" }), HolderReportIdentityMismatch},
		"no role":                           {with(func(h *PublicationCredentialHolder) { h.ReportedRole = "" }), HolderReportRoleUnreported},
		"publisher reported for collector":  {with(func(h *PublicationCredentialHolder) { h.ReportedRole = PublicationRolePublisher }), HolderReportRoleMismatch},
		"collector reported for publisher":  {with(func(h *PublicationCredentialHolder) { h.Role = PublicationRolePublisher }), HolderReportRoleMismatch},
		"publisher consistent": {with(func(h *PublicationCredentialHolder) {
			h.Role, h.ReportedRole = PublicationRolePublisher, PublicationRolePublisher
		}), HolderReportConsistent},
	}
	for name, c := range cases {
		if got := holderReportStatus(c.h, now); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	seen := map[string]bool{}
	for _, s := range PublicationHolderReportStatuses {
		seen[s] = true
	}
	for _, c := range cases {
		if !seen[c.want] {
			t.Errorf("status %s missing from PublicationHolderReportStatuses", c.want)
		}
	}
	if len(seen) != 7 {
		t.Error("status set", PublicationHolderReportStatuses)
	}
}

func TestValidPublicationCredentialRole(t *testing.T) {
	for role, want := range map[string]bool{"publisher": true, "collector": true, "": false, "Collector": false, "owner": false, "collector ": false} {
		if ValidPublicationCredentialRole(role) != want {
			t.Errorf("%q", role)
		}
	}
	r := &PublicationHolderRefusal{Reason: HolderRefusalRoleConflict}
	if r.Unwrap() != ErrConflict || !strings.Contains(r.Error(), HolderRefusalRoleConflict) {
		t.Fatal(r)
	}
}
