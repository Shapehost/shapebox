package previewgateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/ratelimit"
)

// SEC-10: more refusals than the route's 1024 retained attachments.
const sec10Refusals = 1100

func sec10Attachment() machines.PreviewAttachment {
	return machines.PreviewAttachment{Identity: guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: "project-a"}, AttachmentID: "attachment"}, UserID: "user-a"}
}

// SEC-10: a stream-capacity refusal (typed 429 preview_capacity) is decided
// before the attachment row exists, so retries past the route's retained
// bound create no attachment, release none and hold no slot; the route stays
// usable when capacity frees.
func TestGatewayCapacityRefusalsCreateNoAttachment(t *testing.T) {
	g, f, host := testGateway(t)
	f.a = sec10Attachment()
	f.authorize = func() error { return machines.ErrConflict }
	var held []func()
	for i := 0; i < 8; i++ {
		release, scope, ok := g.slots.Acquire("user-a", fmt.Sprint("project-", i))
		if !ok {
			t.Fatal("setup refused", i, scope)
		}
		held = append(held, release)
	}
	for i := 0; i < sec10Refusals; i++ {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, poolRequest(host))
		var body struct{ Error, Scope string }
		if w.Code != 429 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != "preview_capacity" || body.Scope != "user" {
			t.Fatal("refusal", i, w.Code, w.Body.String())
		}
	}
	if f.attached != sec10Refusals || f.created != 0 || f.released != 0 {
		t.Fatal("capacity refusals consumed attachments", f.attached, f.created, f.released)
	}
	if slots, _, _ := g.slots.InUse(); slots != 8 {
		t.Fatal("refusals changed occupancy", slots)
	}
	for _, release := range held {
		release()
	}
	// Capacity freed: the next request is admitted, creates one attachment and
	// discards it because its open never reaches a node (none is connected).
	w := httptest.NewRecorder()
	g.ServeHTTP(w, poolRequest(host))
	if w.Code != 409 || f.created != 1 || f.discarded != 1 || f.released != 0 {
		t.Fatal("route unusable after refusals", w.Code, f.created, f.discarded, f.released)
	}
	if slots, users, projects := g.slots.InUse(); slots != 0 || users != 0 || projects != 0 {
		t.Fatal("slot leaked", slots, users, projects)
	}
}

// SEC-10: a per-user rate refusal of an anonymous admission (typed 429
// rate_limited) is decided before the attachment row exists.
func TestGatewayRateRefusalsCreateNoAttachment(t *testing.T) {
	l := smallPreviewLimits()
	l.AnonymousGlobal = ratelimit.Rate{Burst: 4000, PerSecond: 1}
	l.Client = ratelimit.Rate{Burst: 4000, PerSecond: 1}
	g, f, host, _ := limitedGateway(t, l)
	// The user bucket (burst 6) admits six fresh sessions; each creates one
	// attachment and discards it (no node is connected).
	for i := 0; i < 6; i++ {
		if w := serveGateway(g, previewRequest(host, "192.0.2.1:1", fmt.Sprint("secret-cookie-", i))); w.Code != 409 {
			t.Fatal("within the user bucket", i, w.Code)
		}
	}
	if f.created != 6 || f.discarded != 6 {
		t.Fatal("setup", f.created, f.discarded)
	}
	for i := 0; i < sec10Refusals; i++ {
		wantLimited(t, serveGateway(g, previewRequest(host, "192.0.2.1:1", fmt.Sprint("secret-cookie-r", i))), scopeUser)
	}
	if f.created != 6 || f.discarded != 6 || f.released != 0 {
		t.Fatal("rate refusals consumed attachments", f.created-6, f.discarded-6, f.released)
	}
	if in, _, _ := g.slots.InUse(); in != 0 {
		t.Fatal("slots held", in)
	}
}

// When the store fails after admit (insert or commit), it returns admit's
// slot; the gateway answers the generic 409 and holds nothing.
func TestGatewayAttachFailureAfterAdmitHoldsNoSlot(t *testing.T) {
	g, f, host := testGateway(t)
	f.a = sec10Attachment()
	reached := false
	f.authorize = func() error { reached = true; return nil }
	f.commit = func() error { return errors.New("commit failed") }
	for i := 0; i < 40; i++ {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, poolRequest(host))
		if w.Code != 409 || w.Body.String() != "preview unavailable\n" {
			t.Fatal("failed attach", w.Code, w.Body.String())
		}
	}
	if f.created != 0 || f.released != 0 || reached {
		t.Fatal("failed attach continued", f.created, f.released, reached)
	}
	if slots, users, projects := g.slots.InUse(); slots != 0 || users != 0 || projects != 0 {
		t.Fatal("slot leaked", slots, users, projects)
	}
}

// Fail closed: an attachment whose owner differs from the owner that was
// charged and admitted is released and refused before authorization.
func TestGatewayAttachmentMustMatchAdmittedOwner(t *testing.T) {
	for _, owner := range [][2]string{{"user-b", "project-a"}, {"user-a", "project-b"}} {
		g, f, host := testGateway(t)
		f.a = sec10Attachment()
		f.admitAs = &owner
		reached := false
		f.authorize = func() error { reached = true; return nil }
		w := httptest.NewRecorder()
		g.ServeHTTP(w, poolRequest(host))
		if w.Code != 409 || w.Body.String() != "preview unavailable\n" || f.created != 1 || f.released != 1 || reached {
			t.Fatal("mismatched owner", owner, w.Code, f.created, f.released, reached)
		}
		if slots, users, projects := g.slots.InUse(); slots != 0 || users != 0 || projects != 0 || g.broker.Pending() != 0 {
			t.Fatal("slot leaked", owner, slots, users, projects, g.broker.Pending())
		}
	}
}

// No existence leak: a non-owner (unauthenticated cookie) and the owner of a
// route at its attachment quota get the same generic 409, and the non-owner
// is never admitted (no capacity charged, no attachment).
func TestGatewayQuotaRefusalIndistinguishableFromNonOwner(t *testing.T) {
	answer := func(err error) (int, string, int) {
		g, f, host := testGateway(t)
		f.a = sec10Attachment()
		f.attach = func() error { return err }
		w := httptest.NewRecorder()
		g.ServeHTTP(w, poolRequest(host))
		if slots, _, _ := g.slots.InUse(); slots != 0 {
			t.Fatal("slot held", slots)
		}
		return w.Code, w.Body.String(), f.created
	}
	code, body, created := answer(machines.ErrUnauthorized)
	quotaCode, quotaBody, quotaCreated := answer(machines.ErrQuotaExceeded)
	if code != 409 || code != quotaCode || body != quotaBody || created != 0 || quotaCreated != 0 {
		t.Fatal("distinguishable", code, body, quotaCode, quotaBody, created, quotaCreated)
	}
}

// A capacity refusal of an authenticated session keeps its learned hint, as
// before SEC-10: the session's next request stays recognized and the user is
// not charged twice. A failed authentication still forgets it.
func TestGatewayCapacityRefusalKeepsSessionHint(t *testing.T) {
	g, f, host, _ := limitedGateway(t, smallPreviewLimits())
	var held []func()
	for i := 0; i < 8; i++ {
		release, _, ok := g.slots.Acquire("user-a", fmt.Sprint("project-", i))
		if !ok {
			t.Fatal("setup refused", i)
		}
		held = append(held, release)
	}
	w := serveGateway(g, previewRequest(host, "192.0.2.1:1", "secret-cookie-z"))
	if w.Code != 429 || f.created != 0 {
		t.Fatal("capacity refusal", w.Code, f.created)
	}
	if _, ok := g.limits.hints[sessionDigest("secret-cookie-z")]; !ok {
		t.Fatal("capacity refusal forgot the authenticated session")
	}
	for _, release := range held {
		release()
	}
}
