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

// S3: the collector holder mode is opt-in. "" and "off" leave the stranded
// reasons of S1/S2; only "enforce" adds the holder reasons, after the report
// reasons, in the design's order (§3.2). An unknown mode is refused and
// changes nothing.
func TestPublicationCollectorHoldersMode(t *testing.T) {
	s := NewStore(nil)
	if s.collectorHoldersEnforce || s.strandedReasonSQL() != tombstoneStrandedReason {
		t.Fatal("default is not off")
	}
	if e := s.SetPublicationCollectorHolders(PublicationCollectorHoldersEnforce); e != nil || !s.collectorHoldersEnforce || s.strandedReasonSQL() != tombstoneStrandedReasonEnforced {
		t.Fatal("enforce", e)
	}
	for _, bad := range []string{"on", "ENFORCE", " enforce", "dry-run"} {
		if e := s.SetPublicationCollectorHolders(bad); e != ErrInvalid || !s.collectorHoldersEnforce {
			t.Fatal("unknown mode", bad, e)
		}
	}
	for _, off := range []string{"", PublicationCollectorHoldersOff} {
		s.collectorHoldersEnforce = true
		if e := s.SetPublicationCollectorHolders(off); e != nil || s.collectorHoldersEnforce {
			t.Fatal("off", off, e)
		}
	}
	for _, reason := range []string{StrandedNoCollectorHolder, StrandedCollectorNotHolder, StrandedCollectorRoleMismatch} {
		if strings.Contains(tombstoneStrandedReason, reason) {
			t.Error("off derives", reason)
		}
	}
	last := strings.Index(tombstoneStrandedReasonEnforced, "collector_identity_mismatch")
	for _, reason := range []string{StrandedNoCollectorHolder, StrandedCollectorNotHolder, StrandedCollectorRoleMismatch} {
		at := strings.Index(tombstoneStrandedReasonEnforced, "'"+reason+"'")
		if at < last {
			t.Fatal("holder reason out of order", reason)
		}
		last = at
	}
	if strings.Contains(tombstoneStrandedReasonEnforced, "$STALE") || len(PublicationStrandedReasons) != 7 {
		t.Fatal("stranded reason set", PublicationStrandedReasons)
	}
}
