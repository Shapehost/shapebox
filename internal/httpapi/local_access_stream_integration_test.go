//go:build integration

package httpapi

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/operations"
)

// A project removal and a password change have different scopes. Keep a
// second reader on the same operation to prove later events were delivered
// while an affected stream closed.
func TestLocalAccessStreamRevocationScope(t *testing.T) {
	f := newEventFixture(t)
	provision := func(key, action string, spec auth.ProvisionSpec, password string) auth.ProvisionReceipt {
		t.Helper()
		receipt, err := f.service.Provision(f.ctx, f.token, strings.Repeat(key, 32), action, spec, password)
		if err != nil {
			t.Fatal(action, err)
		}
		return receipt
	}
	account := func(key, email string) (string, string) {
		t.Helper()
		id := provision(key, "user.create", auth.ProvisionSpec{Email: email}, eventsPassword).UserID
		login, err := f.service.Login(f.ctx, email, eventsPassword)
		if err != nil {
			t.Fatal(err)
		}
		return id, login.SessionToken
	}
	alice, a := account("1", "alice@example.test")
	bob, b := account("2", "bob@example.test")
	provision("3", "member.set", auth.ProvisionSpec{ProjectID: f.project, UserID: alice, Role: "viewer"}, "")
	provision("4", "member.set", auth.ProvisionSpec{ProjectID: f.project, UserID: bob, Role: "viewer"}, "")
	other := *f
	other.project = provision("5", "project.create", auth.ProvisionSpec{OwnerID: alice, Name: "Second"}, "").ProjectID
	store := operations.Store{DB: f.db}
	op, _, err := store.Admit(f.ctx, operations.Request{ProjectID: other.project, Action: "machine.create", IdempotencyKey: "second", DesiredState: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	other.operation = op.ID

	open := func(target *eventFixture, token string, want int) *bufio.Reader {
		t.Helper()
		res, cancel := target.openAs(t, token)
		t.Cleanup(cancel)
		t.Cleanup(func() { res.Body.Close() })
		if res.StatusCode != want {
			t.Fatalf("stream status %d, want %d", res.StatusCode, want)
		}
		if want != 200 {
			body, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatal(err)
			}
			var refusal map[string]string
			if err := json.Unmarshal(body, &refusal); err != nil {
				t.Fatal(err)
			}
			switch want {
			case 429:
				if len(refusal) != 2 || refusal["error"] != "too_many_streams" || refusal["scope"] != "session" || res.Header.Get("Retry-After") == "" {
					t.Fatal("expected a session limit with retry guidance")
				}
			case 404:
				if len(refusal) != 1 || refusal["error"] != "not_found" {
					t.Fatal("expected only a generic not_found response")
				}
			}
			return nil
		}
		reader := bufio.NewReader(res.Body)
		if !strings.Contains(readEvent(t, reader), eventCursor(target.project, target.operation, 0)) {
			t.Fatal("wrong initial revision")
		}
		return reader
	}
	advance := func(target *eventFixture, rev int64, state string) {
		t.Helper()
		if _, _, err := store.Transition(f.ctx, operations.TransitionRequest{ProjectID: target.project, OperationID: target.operation, Key: state, Status: state, ExpectedRevision: rev}); err != nil {
			t.Fatal(err)
		}
	}
	closed := func(reader *bufio.Reader) {
		t.Helper()
		if rest, err := io.ReadAll(reader); err != nil || strings.Contains(string(rest), "data:") {
			t.Fatal("expected clean closure without later events", err)
		}
	}

	shared := open(f, a, 200)
	own := open(&other, a, 200)
	// At the session limit, authorize the project and operation pair before
	// disclosing the limit. Alice can access both operations under their own projects.
	mixed := other
	mixed.operation = f.operation
	open(&mixed, a, 404)
	open(&other, a, 429)
	peer := open(f, b, 200)
	open(&other, b, 404)
	provision("6", "member.remove", auth.ProvisionSpec{ProjectID: f.project, UserID: alice}, "")
	advance(f, 0, "running")
	advance(&other, 0, "running")
	closed(shared)
	open(f, a, 404)
	if !strings.Contains(readEvent(t, peer), eventCursor(f.project, f.operation, 1)) || !strings.Contains(readEvent(t, own), eventCursor(other.project, other.operation, 1)) {
		t.Fatal("membership removal disturbed an unrelated stream")
	}
	waitStreamSlots(t, f.handler, 2)

	// The revoked stream freed a slot on this same session. Fill it again
	// and verify a removed membership stays hidden even at capacity.
	replay := open(&other, a, 200)
	if !strings.Contains(readEvent(t, replay), eventCursor(other.project, other.operation, 1)) {
		t.Fatal("missing replay in the reclaimed session slot")
	}
	open(&other, a, 429)
	open(f, a, 404)
	waitStreamSlots(t, f.handler, 3)

	const replacement = "replacement events password"
	if _, err := f.service.ChangePassword(f.ctx, a, eventsPassword, replacement); err != nil {
		t.Fatal(err)
	}
	advance(&other, 1, "succeeded")
	advance(f, 1, "succeeded")
	closed(own)
	closed(replay)
	open(&other, a, 401)
	if !strings.Contains(readEvent(t, peer), eventCursor(f.project, f.operation, 2)) {
		t.Fatal("password change disturbed another account")
	}
	closed(peer)

	// A fresh login restores the account's own history, never its removed role.
	fresh, err := f.service.Login(f.ctx, "alice@example.test", replacement)
	if err != nil {
		t.Fatal(err)
	}
	open(f, fresh.SessionToken, 404)
	history := open(&other, fresh.SessionToken, 200)
	for _, revision := range []int64{1, 2} {
		if !strings.Contains(readEvent(t, history), eventCursor(other.project, other.operation, revision)) {
			t.Fatalf("missing revision %d after fresh login", revision)
		}
	}
	closed(history)
	waitStreamSlots(t, f.handler, 0)
}
