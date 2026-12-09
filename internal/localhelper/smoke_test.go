package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

const smokeTestID = "0123456789abcdef0123456789abcdef"

func TestSmokeDisabled(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/linux-smoke", strings.NewReader(`{"operation_id":"`+smokeTestID+`"}`))
	w := httptest.NewRecorder()
	serveSmoke(w, r, nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status %d", w.Code)
	}
}
func TestSmokeRejectsUntrustedRequestFields(t *testing.T) {
	cases := []struct{ name, method, path, media, body string }{
		{"method", "GET", "/v1/linux-smoke", "application/json", `{"operation_id":"` + smokeTestID + `"}`},
		{"query", "POST", "/v1/linux-smoke?profile=/etc/shadow", "application/json", `{"operation_id":"` + smokeTestID + `"}`},
		{"empty query", "POST", "/v1/linux-smoke?", "application/json", `{"operation_id":"` + smokeTestID + `"}`},
		{"media", "POST", "/v1/linux-smoke", "text/plain", `{"operation_id":"` + smokeTestID + `"}`},
		{"unknown field", "POST", "/v1/linux-smoke", "application/json", `{"operation_id":"` + smokeTestID + `","command":"id"}`},
		{"uppercase identity", "POST", "/v1/linux-smoke", "application/json", `{"operation_id":"0123456789ABCDEF0123456789ABCDEF"}`},
		{"path identity", "POST", "/v1/linux-smoke", "application/json", `{"operation_id":"../../etc/shadow"}`},
		{"missing identity", "POST", "/v1/linux-smoke", "application/json", `{}`},
		{"trailing value", "POST", "/v1/linux-smoke", "application/json", `{"operation_id":"` + smokeTestID + `"} {}`},
		{"oversize whitespace", "POST", "/v1/linux-smoke", "application/json", `{"operation_id":"` + smokeTestID + `"}` + strings.Repeat(" ", 1024)},
		{"empty body", "POST", "/v1/linux-smoke", "application/json", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.media)
			w := httptest.NewRecorder()
			serveSmoke(w, r, func(context.Context, string) (hostruntime.Receipt, error) {
				called = true
				return hostruntime.Receipt{}, nil
			})
			if w.Code != http.StatusBadRequest || called {
				t.Fatalf("status=%d called=%v", w.Code, called)
			}
		})
	}
}
func TestSmokeReturnsCleanFailedReceiptWithoutReadiness(t *testing.T) {
	receipt := hostruntime.Receipt{Version: 1, Scope: SmokeScope, OperationID: smokeTestID, Success: false, ErrorCode: "smoke_failed", Evidence: hostruntime.Evidence{CleanupVerified: true}}
	r := httptest.NewRequest(http.MethodPost, "/v1/linux-smoke", strings.NewReader(`{"operation_id":"`+smokeTestID+`"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	called := 0
	serveSmoke(w, r, func(ctx context.Context, id string) (hostruntime.Receipt, error) {
		called++
		if id != smokeTestID {
			t.Errorf("wrong operation ID")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("missing execution deadline")
		}
		return receipt, nil
	})
	if w.Code != http.StatusOK || called != 1 {
		t.Fatalf("status=%d called=%d", w.Code, called)
	}
	var response SmokeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Version != ProtocolVersion || response.Scope != SmokeScope || response.Ready || response.Receipt.Success || response.Receipt.OperationID != smokeTestID || !response.Receipt.Evidence.CleanupVerified || response.Receipt.ErrorCode != "smoke_failed" {
		t.Fatalf("unexpected response %+v", response)
	}
}
func TestSmokeErrorDoesNotExposePrivateDiagnostics(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/linux-smoke", strings.NewReader(`{"operation_id":"`+smokeTestID+`"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	serveSmoke(w, r, func(context.Context, string) (hostruntime.Receipt, error) {
		return hostruntime.Receipt{}, errors.New("private /root/credentials detail")
	})
	if w.Code != http.StatusConflict || strings.Contains(w.Body.String(), "credentials") || strings.Contains(w.Body.String(), "private") {
		t.Fatalf("unexpected error response %d %q", w.Code, w.Body.String())
	}
}
