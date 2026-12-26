package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
)

func TestTeardownApprovalRequestScope(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	statement := []byte("shapebox/teardown-export-approval/v2\x00fixture")
	digest := fmt.Sprintf("%x", sha256.Sum256(statement))
	var admins [2]auth.Principal
	for i := range admins {
		admins[i] = auth.Principal{
			User:      auth.User{ID: strings.Repeat([]string{"a", "b"}[i], 32), PlatformAdmin: true},
			SessionID: strings.Repeat([]string{"c", "d"}[i], 32),
			ExpiresAt: time.Now().Add(time.Minute),
		}
	}
	signature := func(i int) []byte { return bytes.Repeat([]byte{byte(i + 1)}, ed25519.SignatureSize) }
	payload := func(hash string, sig []byte) string {
		b, err := json.Marshal(struct {
			StatementSHA256 string `json:"statement_sha256"`
			Signature       []byte `json:"signature"`
		}{hash, sig})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	h := &Handler{secure: true}
	request := func(method string, p auth.Principal, body string) *httptest.ResponseRecorder {
		attributed := audit.WithRequest(ctx, audit.Request{UserID: p.User.ID, AuthSessionID: p.SessionID, AuthnMethod: audit.AuthnSession})
		r := httptest.NewRequestWithContext(attributed, method, "https://example.test/v1/admin/teardown-approval", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		if !h.teardownApprovalRequest(w, r, p) {
			t.Fatal("approval path was not handled")
		}
		return w
	}
	valid := payload(digest, signature(0))
	if w := request(http.MethodPost, admins[0], valid); w.Code != http.StatusNotFound {
		t.Fatalf("default handler returned %d", w.Code)
	}
	h.teardownApprovals = &teardownApprovalInbox{}
	calls := 0
	submit := func(step context.Context, p auth.Principal, sig []byte) error {
		a, ok := audit.RequestFrom(step)
		if calls >= len(admins) || p != admins[calls] || !ok || a.UserID != p.User.ID || a.AuthSessionID != p.SessionID ||
			a.AuthnMethod != audit.AuthnSession || !bytes.Equal(sig, signature(calls)) {
			t.Errorf("unexpected approval at index %d", calls)
			return fmt.Errorf("unexpected submission")
		}
		calls++
		return nil
	}
	err := h.teardownApprovals.collect(ctx, statement, submit, func(step context.Context, got []byte) error {
		if !bytes.Equal(got, statement) {
			t.Fatal("review statement changed")
		}
		if err := h.teardownApprovals.collect(step, statement, submit, func(context.Context, []byte) error {
			t.Fatal("nested review started")
			return nil
		}); err == nil {
			t.Fatal("accepted overlapping review")
		}
		ordinary := admins[0]
		ordinary.User.PlatformAdmin = false
		for _, tc := range []struct {
			name, method string
			p            auth.Principal
			body         string
		}{
			{"method", http.MethodGet, admins[0], valid},
			{"nonadmin", http.MethodPost, ordinary, valid},
			{"malformed", http.MethodPost, admins[0], "{"},
			{"trailing", http.MethodPost, admins[0], valid + "\n"},
			{"oversize", http.MethodPost, admins[0], valid + strings.Repeat(" ", 513)},
			{"wrong digest", http.MethodPost, admins[0], payload(strings.Repeat("a", 64), signature(0))},
			{"short signature", http.MethodPost, admins[0], payload(digest, signature(0)[:63])},
		} {
			if w := request(tc.method, tc.p, tc.body); w.Code < 400 || w.Code >= 500 || calls != 0 {
				t.Fatalf("%s returned %d with %d submissions", tc.name, w.Code, calls)
			}
		}
		want := `{"accepted":true,"statement_sha256":"` + digest + `"}` + "\n"
		for i, p := range admins {
			w := request(http.MethodPost, p, payload(digest, signature(i)))
			if w.Code != http.StatusOK || w.Body.String() != want || calls != i+1 {
				t.Fatalf("approval %d returned %d with %d submissions or unexpected receipt", i, w.Code, calls)
			}
		}
		if w := request(http.MethodPost, admins[0], valid); w.Code != http.StatusConflict || calls != 2 {
			t.Fatalf("third approval returned %d with %d submissions", w.Code, calls)
		}
		return nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("review returned %v with %d submissions", err, calls)
	}
	if w := request(http.MethodPost, admins[0], valid); w.Code < 400 || w.Code >= 500 || calls != 2 {
		t.Fatalf("closed review returned %d with %d submissions", w.Code, calls)
	}
}

func TestTeardownApprovalIncompleteAndCanceled(t *testing.T) {
	inbox := &teardownApprovalInbox{}
	statement := []byte("shapebox/teardown-export-approval/v2\x00fixture")
	submit := func(context.Context, auth.Principal, []byte) error {
		return fmt.Errorf("unexpected submission")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := inbox.collect(ctx, statement, submit, func(context.Context, []byte) error { return nil }); err == nil {
		t.Fatal("review succeeded without approvals")
	}
	cancel()
	if err := inbox.collect(ctx, statement, submit, func(context.Context, []byte) error {
		t.Fatal("canceled review started")
		return nil
	}); err == nil {
		t.Fatal("accepted canceled review")
	}
}
