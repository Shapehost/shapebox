package audit

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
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

func TestUpgradeAuthorizationRefusalContract(t *testing.T) {
	ctx := WithRequest(t.Context(), Request{UserID: "admin", AuthnMethod: AuthnSession, AuthSessionID: "session"})
	base := Admin("admin", "node.upgrade.authorize", OutcomeRefused).Target("", "node-a")
	refused := base.Reason("conflict").With("suppressed", 0)
	for _, e := range []Event{refused, refused.Reason("unauthorized").With("suppressed", int64(maxSafeInt))} {
		spec, err := validate(e.fill(ctx))
		if err != nil || spec.TargetKind != "node" {
			t.Fatal("valid administrator refusal", err)
		}
	}

	grant := base
	grant.Outcome = OutcomeSucceeded
	digest := strings.Repeat("a", 64)
	grant = grant.With("authorization_sha256", digest, "class", "ii", "generation_sha256", digest,
		"target_artifacts_sha256", digest, "expires_at", "2026-12-13T21:24:01Z")
	if _, err := validate(grant.fill(ctx)); err != nil {
		t.Fatal("grant contract changed after refusal", err)
	}
	withGrant := refused
	withGrant.Details = grant.Details
	for name, e := range map[string]Event{
		"missing reason":    refused.Reason(""),
		"other reason":      refused.Reason("throttled"),
		"missing count":     base.Reason("conflict"),
		"negative count":    refused.With("suppressed", -1),
		"negative int64":    refused.With("suppressed", int64(-1)),
		"unsafe count":      refused.With("suppressed", int64(maxSafeInt+1)),
		"fraction":          refused.With("suppressed", 1.5),
		"text count":        refused.With("suppressed", "1"),
		"operation":         refused.Operation("op"),
		"project":           refused.Target("project", "node-a"),
		"long node":         refused.Target("", strings.Repeat("x", 129)),
		"missing node":      refused.Target("", ""),
		"grant data":        withGrant,
		"extra digest":      refused.With("authorization_sha256", digest),
		"grant with count":  grant.With("suppressed", 0),
		"grant with reason": grant.Reason("unauthorized"),
		"non-admin":         User("admin", base.Action, OutcomeRefused).Target("", "node-a").Reason("conflict").With("suppressed", 0),
		"foreign session":   Admin("other", base.Action, OutcomeRefused).Target("", "node-a").Reason("conflict").With("suppressed", 0),
		"non-session":       refused.Authn(AuthnAPIKey, ""),
	} {
		if _, err := validate(e.fill(ctx)); !errors.Is(err, ErrInvalidEvent) {
			t.Errorf("%s: expected invalid event, got %v", name, err)
		}
	}
	for _, e := range []Event{refused, refused.Authn(AuthnSession, "")} {
		if _, err := validate(e.fill(t.Context())); !errors.Is(err, ErrInvalidEvent) {
			t.Error("accepted a refusal without a session", err)
		}
	}
}

func TestUpgradeHeartbeatAuditContract(t *testing.T) {
	ctx := WithRequest(t.Context(), Request{UserID: "admin", AuthnMethod: AuthnSession, AuthSessionID: "session"})
	for _, action := range []string{"node.upgrade.heartbeat.register", "node.upgrade.heartbeat.confirm"} {
		t.Run(action, func(t *testing.T) {
			base := Admin("admin", action, OutcomeSucceeded).Target("", "node-a").With(
				"direction", "forward", "authorization_sha256", strings.Repeat("a", 64),
				"plan_sha256", strings.Repeat("b", 64), "generation_sha256", strings.Repeat("c", 64))
			for _, direction := range []string{"forward", "rollback"} {
				e := base.With("direction", direction)
				if action == "node.upgrade.heartbeat.confirm" && direction == "rollback" {
					e = e.With("confirmation_sha256", strings.Repeat("d", 64))
				}
				for _, filled := range []Event{e.fill(ctx), e.Authn(AuthnSession, "session").fill(t.Context())} {
					spec, err := validate(filled)
					if err != nil || spec.TargetKind != "node" || filled.AuthSessionID != "session" {
						t.Fatal(direction, err)
					}
				}
			}
			refuse := func(name string, e Event) {
				t.Helper()
				if _, err := validate(e); !errors.Is(err, ErrInvalidEvent) {
					t.Errorf("accepted %s: %v", name, err)
				}
			}
			refuse("no session", base.fill(t.Context()))
			refuse("foreign session", base.fill(WithRequest(t.Context(), Request{UserID: "other", AuthnMethod: AuthnSession, AuthSessionID: "session"})))
			valid := base.fill(ctx)
			digest := strings.Repeat("d", 64)
			refuse("forward archive", valid.With("confirmation_sha256", digest))
			rollback := valid.With("direction", "rollback")
			if action == "node.upgrade.heartbeat.register" {
				refuse("registration archive", rollback.With("confirmation_sha256", digest))
			} else {
				refuse("missing archive", rollback)
				for _, value := range []any{1, "", digest[1:], strings.ToUpper(digest)} {
					refuse("invalid archive", rollback.With("confirmation_sha256", value))
				}
				refuse("raw invocation", rollback.With("confirmation_sha256", digest, "invocation", "private"))
			}
			for k := range valid.Details {
				missing := valid
				missing.Details = maps.Clone(valid.Details)
				delete(missing.Details, k)
				refuse("missing "+k, missing)
				refuse("wrong type "+k, valid.With(k, 1))
				if strings.HasSuffix(k, "_sha256") {
					refuse("uppercase "+k, valid.With(k, strings.Repeat("A", 64)))
					refuse("short "+k, valid.With(k, strings.Repeat("a", 63)))
				}
			}
			for name, e := range map[string]Event{
				"other direction": valid.With("direction", "restored"),
				"handle":          valid.With("handle", "opaque"),
				"invocation":      valid.With("invocation", "source"),
				"operation":       valid.Operation("op"),
				"project":         valid.Target("project", "node-a"),
				"missing node":    valid.Target("", ""),
				"reason":          valid.Reason("conflict"),
				"empty session":   valid.Authn(AuthnSession, ""),
				"password":        valid.Authn(AuthnPassword, "session"),
				"API key":         valid.Authn(AuthnAPIKey, ""),
			} {
				refuse(name, e)
			}
			wrong := valid
			wrong.PlatformAdmin = false
			refuse("ordinary user", wrong)
			wrong = valid
			wrong.ActorKind = ActorOperatorCLI
			refuse("operator", wrong)
			wrong = valid
			wrong.Outcome = OutcomeAccepted
			refuse("accepted", wrong)
			wrong.Outcome = OutcomeRefused
			refuse("refused", wrong.Reason("conflict"))
		})
	}
}

func TestHistoricalRollbackConfirmationAudit(t *testing.T) {
	// Older rows commit only to the four original fields. Verification must
	// preserve those bytes even though new events require the archive digest.
	r := chain(1)[0]
	r.Action, r.ReasonCode = "node.upgrade.heartbeat.confirm", ""
	d := strings.Repeat("a", 64)
	r.Details = []byte(`{"authorization_sha256":"` + d + `","direction":"rollback","generation_sha256":"` + d + `","plan_sha256":"` + d + `"}`)
	r.RowHash = Hash(r, r.PrevHash)
	if got := verifyRows([]Row{r}, 1, 1, r.RowHash); got.Result != ResultPassUnanchoredTail || got.Events != 1 {
		t.Fatal("historical confirmation unreadable")
	}
}

func TestRollbackAuditEvent(t *testing.T) {
	p := RollbackAuditPins{Actor: strings.Repeat("a", 32), Session: strings.Repeat("b", 32)}
	r := upgradegrant.RollbackHeartbeatRegistration{Node: strings.Repeat("c", 32), Generation: strings.Repeat("1", 64),
		Binding: upgradegrant.ReplayBinding{AuthorizationSHA256: strings.Repeat("2", 64), PlanSHA256: strings.Repeat("3", 64)}}
	digest := strings.Repeat("4", 64)
	details := map[string]any{"direction": "rollback", "authorization_sha256": r.Binding.AuthorizationSHA256,
		"plan_sha256": r.Binding.PlanSHA256, "generation_sha256": r.Generation, "confirmation_sha256": digest}
	encode := func(d map[string]any) []byte {
		t.Helper()
		raw, err := canonicalDetails(d)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	row := Row{ActorKind: "user", ActorID: p.Actor, PlatformAdmin: true, AuthnMethod: "session", AuthSessionID: p.Session,
		Action: "node.upgrade.heartbeat.confirm", Outcome: "succeeded", TargetKind: "node", TargetID: r.Node, Details: encode(details)}
	if !p.matches(row, r, digest) {
		t.Fatal("refused exact confirmation")
	}
	for name, change := range map[string]func(*Row){
		"wrong target":   func(v *Row) { v.TargetID = p.Actor },
		"ordinary user":  func(v *Row) { v.PlatformAdmin = false },
		"wrong method":   func(v *Row) { v.AuthnMethod = "password" },
		"node principal": func(v *Row) { v.NodeCertFingerprint = make([]byte, 32) },
		"refusal":        func(v *Row) { v.Outcome = "refused" },
		"wrong action":   func(v *Row) { v.Action = "node.upgrade.heartbeat.register" },
	} {
		v := row
		change(&v)
		if p.matches(v, r, digest) {
			t.Fatal("accepted", name)
		}
	}
	for field, value := range map[string]string{
		"invocation": "unexpected", "direction": "forward", "generation_sha256": digest,
		"plan_sha256": digest, "authorization_sha256": digest, "confirmation_sha256": r.Generation,
	} {
		modified := maps.Clone(details)
		modified[field] = value
		row.Details = encode(modified)
		if p.matches(row, r, digest) {
			t.Fatal("accepted mismatched", field)
		}
	}
	delete(details, "confirmation_sha256")
	row.Details = encode(details)
	if p.matches(row, r, digest) {
		t.Fatal("historical confirmation without commitment satisfied review")
	}
}
