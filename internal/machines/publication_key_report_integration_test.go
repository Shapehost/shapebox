//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPublicationCredentialKeyReport(t *testing.T) {
	s, db, ctx, cert, _, pub, backend := publicationRestoreFixture(t)
	if err := s.SetPublicationCollectorHolders(PublicationCollectorHoldersEnforce); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TombstonePublication(ctx, "operator", "project", pub.ID, "delete", time.Hour); err != nil {
		t.Fatal(err)
	}
	expireGrace(t, db, ctx, pub.ID)
	first, second := strings.Repeat("12", 32), strings.Repeat("ab", 32)
	report := func(digest string) {
		t.Helper()
		page, err := s.NextPublicationCollectionPageWithCredentialReport(ctx, cert, backend, &backend, PublicationRoleCollector, digest)
		if err != nil || page != nil {
			t.Fatal("unexpected hand-out", err)
		}
	}
	// A fingerprint cannot supply the missing collector grant.
	report(first)
	holder, _, err := s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", backend, PublicationRolePublisher)
	if err != nil {
		t.Fatal(err)
	}
	read := func(want string) time.Time {
		t.Helper()
		l, err := s.ListPublicationCredentialHolders(ctx, "admin", "node-a")
		if err != nil {
			t.Fatal(err)
		}
		h := holderByID(t, l, holder.ID)
		if h.ReportedAccessKeyIDSHA256 != want || h.ReportedAt == nil || h.ReportedBackend == nil || !samePublicationIdentity(*h.ReportedBackend, backend) {
			t.Fatal("incorrect holder evidence")
		}
		return *h.ReportedAt
	}
	at := read(first)
	report(first)
	if !at.Equal(read(first)) {
		t.Fatal("unchanged poll rewrote fresh evidence")
	}
	report(second)
	read(second)
	bad := backend
	bad.Scope = "unrecognized"
	for _, tc := range []struct {
		b            *PublicationBackend
		role, digest string
	}{
		{nil, PublicationRoleCollector, first}, {&bad, PublicationRoleCollector, first},
		{&backend, "", first}, {&backend, "invalid", first},
		{&backend, PublicationRoleCollector, strings.ToUpper(second)},
		{&backend, PublicationRoleCollector, first[:63]}, {&backend, PublicationRoleCollector, first + "0"},
	} {
		if _, err := s.NextPublicationCollectionPageWithCredentialReport(ctx, cert, backend, tc.b, tc.role, tc.digest); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid report", err)
		}
	}
	read(second)
	if l, err := s.ListPublicationCredentialHolders(ctx, "operator", "node-a"); !errors.Is(err, ErrUnauthorized) || len(l.Holders) != 0 {
		t.Fatal("non-admin holder evidence")
	}
	tomb, err := s.GetPublicationTombstone(ctx, "operator", "project", pub.ID)
	if err != nil || tomb == nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(tomb)
	if err != nil || strings.Contains(string(raw), second) || strings.Contains(string(raw), "access_key_id") {
		t.Fatal("tenant-visible key evidence")
	}
	// A legacy request must clear even a very recent report immediately.
	if _, err := s.NextPublicationCollectionSinglePageWithRole(ctx, cert, backend, &backend, PublicationRoleCollector); err != nil {
		t.Fatal(err)
	}
	read("")
	report(second)
	revokeNode(t, db, ctx, "node-a")
	if _, err := s.NextPublicationCollectionPageWithCredentialReport(ctx, cert, backend, &backend, PublicationRoleCollector, first); err == nil {
		t.Fatal("revoked node replaced report")
	}
	read(second)
	l, err := s.ListPublicationCredentialHoldersFiltered(ctx, "admin", "node-a", true)
	if err != nil || len(l.Holders) != 1 || !l.Holders[0].RotationDue {
		t.Fatal("report wrongly cleared rotation", err)
	}
}
