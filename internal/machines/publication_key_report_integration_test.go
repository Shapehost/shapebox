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

func TestPublicationCredentialKeyReportCollectorWithdrawal(t *testing.T) {
	s, db, ctx, cert, _, pub, backend := publicationRestoreFixture(t)
	if err := s.SetPublicationCollectorHolders(PublicationCollectorHoldersEnforce); err != nil {
		t.Fatal(err)
	}
	holder, _, err := s.GrantPublicationCredentialHolder(ctx, "admin", "node-a", backend, PublicationRoleCollector)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.TombstonePublication(ctx, "operator", "project", pub.ID, "delete", time.Hour); err != nil {
		t.Fatal(err)
	}
	expireGrace(t, db, ctx, pub.ID)
	poll := func(digest string) *PublicationCollectionPage {
		t.Helper()
		page, err := s.NextPublicationCollectionPageWithCredentialReport(ctx, cert, backend, &backend, PublicationRoleCollector, digest)
		if err != nil {
			t.Fatal(err)
		}
		list, err := s.ListPublicationCredentialHolders(ctx, "admin", "node-a")
		if err != nil {
			t.Fatal(err)
		}
		if holderByID(t, list, holder.ID).ReportedAccessKeyIDSHA256 != digest {
			t.Fatal("collector report missing from holder evidence")
		}
		return page
	}
	first := strings.Repeat("12", 32)
	page := poll(first)
	if page == nil || page.PublicationID != pub.ID || page.Attempt != 1 {
		t.Fatal("expected first collection hand-out")
	}
	raw, err := json.Marshal(page)
	if err != nil || strings.Contains(string(raw), first) || strings.Contains(string(raw), "access_key_id") {
		t.Fatal("key evidence in collection hand-out", err)
	}
	run, err := AssemblePublicationCollection([]PublicationCollectionPage{*page})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RevokePublicationCredentialHolder(ctx, "admin", holder.ID); err != nil {
		t.Fatal(err)
	}
	progress := PublicationCollectionProgressReport{
		PublicationID: pub.ID, TombstoneOperationID: page.TombstoneOperationID,
		PlanSHA256: page.PlanSHA256, Attempt: page.Attempt,
	}
	if _, _, err := s.ReportPublicationCollectionProgress(ctx, cert, progress); !errors.Is(err, ErrConflict) {
		t.Fatal("progress after withdrawal", err)
	}
	if _, _, err := s.CompletePublicationCollection(ctx, cert, completedReport(run.Collection)); !errors.Is(err, ErrConflict) {
		t.Fatal("completion after withdrawal", err)
	}
	// A changed fingerprint refreshes the withdrawn holder's evidence only.
	if poll(strings.Repeat("ab", 32)) != nil {
		t.Fatal("new fingerprint restored collection authority")
	}
	tomb, err := s.GetPublicationTombstone(ctx, "operator", "project", pub.ID)
	if err != nil || tomb == nil || tomb.CollectedAt != nil || tomb.CollectionAttempts != page.Attempt || tomb.StrandedReason != StrandedNoCollectorHolder {
		t.Fatal("expected an uncollected, stranded tombstone", err)
	}
	if !remoteHeld(t, db, ctx, pub.ID) {
		t.Fatal("withdrawal released the remote charge")
	}
}
