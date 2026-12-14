package audit

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
)

func TestUpgradeAuditContract(t *testing.T) {
	ctx := context.Background()
	digest := strings.Repeat("a", 64)
	authorize := Admin("admin", "node.upgrade.authorize", OutcomeSucceeded).Target("", "node-a").With(
		"authorization_sha256", digest, "class", "ii", "generation_sha256", digest, "target_artifacts_sha256", digest, "expires_at", "2026-12-13T21:24:01.123456Z")
	report := Node("node-a", make([]byte, 32), "node.upgrade.reported", OutcomeSucceeded).Target("", "node-a").With(
		"authorization_sha256", digest, "receipt_sha256", digest, "generation_sha256", digest, "outcome", "completed", "authorization_state", "open")
	expired := System("controller", "node.upgrade.expired", OutcomeSucceeded).Target("", "node-a").With("authorization_sha256", digest)
	voided := System("controller", "node.upgrade.voided", OutcomeSucceeded).Target("", "node-a").With("authorization_sha256", digest).Reason("uncordoned")
	accept := func(e Event) {
		t.Helper()
		spec, err := validate(e.fill(ctx))
		if err != nil || spec.TargetKind != "node" {
			t.Fatal(e.Action, err)
		}
	}
	refuse := func(e Event) {
		t.Helper()
		if _, err := validate(e.fill(ctx)); !errors.Is(err, ErrInvalidEvent) {
			t.Fatal("accepted invalid upgrade event", e.Action, err)
		}
	}
	for _, e := range []Event{authorize, report, expired, voided} {
		accept(e)
		for key := range e.Details {
			missing := e
			missing.Details = maps.Clone(e.Details)
			delete(missing.Details, key)
			refuse(missing)
			if strings.HasSuffix(key, "_sha256") {
				refuse(e.With(key, strings.Repeat("A", 64)))
				refuse(e.With(key, "short"))
			}
		}
		refuse(e.Target("project", e.TargetID))
		refuse(e.With("envelope", "sensitive"))
		refuse(e.With("authorization_sha256", 1))
		wrong := e
		wrong.Outcome = OutcomeAccepted
		refuse(wrong)
		wrong = e
		wrong.PlatformAdmin = !wrong.PlatformAdmin
		refuse(wrong)
		wrong = e
		wrong.ActorKind = ActorOperatorCLI
		refuse(wrong)
	}
	accept(authorize.Authn(AuthnSession, "session"))
	// RecordAndCommit fills the administrator's session from the HTTP
	// request. System and node events must never inherit that credential.
	request := WithRequest(ctx, Request{UserID: authorize.ActorID, AuthSessionID: "session", AuthnMethod: AuthnSession})
	for _, e := range []Event{authorize, report, expired, voided} {
		filled := e.fill(request)
		accept(filled)
		if (filled.AuthSessionID == "session") != (e.ActorKind == ActorUser) {
			t.Fatal("wrong session attribution", e.Action)
		}
	}
	for _, state := range []string{"voided", "open"} {
		for _, outcome := range []string{"completed", "rolled_back", "node_unverified", "rollback_failed"} {
			accept(report.With("authorization_state", state, "outcome", outcome))
		}
	}
	for _, reason := range []string{"placement", "generation_changed"} {
		accept(voided.Reason(reason))
	}
	for _, e := range []Event{
		authorize.With("class", "iii"),
		authorize.Authn(AuthnSession, ""),
		authorize.Authn(AuthnNone, "session"),
		authorize.Authn(AuthnTicket, ""),
		authorize.Authn(AuthnNodeMTLS, ""),
		authorize.With("expires_at", "2026-12-13T21:24:01+00:00"),
		authorize.With("expires_at", "soon"),
		authorize.With("expires_at", "0001-01-01T00:00:00Z"),
		report.Target("", "node-b"),
		report.Authn(AuthnTicket, ""),
		report.Authn(AuthnNodeMTLS, "session"),
		report.With("authorization_state", "expired"),
		report.With("outcome", "accepted"),
		voided.Reason(""),
		voided.Reason("other"),
		expired.Reason("placement"),
		expired.Authn(AuthnSession, "session"),
	} {
		refuse(e)
	}
}
