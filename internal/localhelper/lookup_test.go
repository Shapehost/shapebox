//go:build linux

package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestLookupRejectsUntrustedRequests(t *testing.T) {
	for _, v := range []struct{ method, path, body string }{
		{"POST", "/v1/linux-smoke/receipts/" + smokeTestID, ""},
		{"GET", "/v1/linux-smoke/receipts/" + smokeTestID + "?", ""},
		{"GET", "/v1/linux-smoke/receipts/" + smokeTestID + "?path=x", ""},
		{"GET", "/v1/linux-smoke/receipts/" + smokeTestID, "{}"},
		{"GET", "/v1/linux-smoke/receipts/../../secret", ""},
	} {
		w := httptest.NewRecorder()
		called := false
		serveLookup(w, httptest.NewRequest(v.method, v.path, strings.NewReader(v.body)), func(context.Context, string) (hostruntime.Receipt, error) {
			called = true
			return hostruntime.Receipt{}, nil
		})
		if w.Code != 400 || called {
			t.Fatal(v, w.Code, called)
		}
	}
}
func TestLookupHistoryMissingAndUncertain(t *testing.T) {
	for _, v := range []struct {
		err   error
		code  int
		found bool
	}{{nil, 200, true}, {hostruntime.ErrNotFound, 200, false}, {hostruntime.ErrRecoveryRequired, 409, false}, {hostruntime.ErrBusy, 409, false}, {errors.New("private path secret"), 409, false}} {
		w := httptest.NewRecorder()
		serveLookup(w, httptest.NewRequest("GET", "/v1/linux-smoke/receipts/"+smokeTestID, nil), func(context.Context, string) (hostruntime.Receipt, error) {
			return hostruntime.Receipt{Version: 1, Scope: SmokeScope, OperationID: smokeTestID, Evidence: hostruntime.Evidence{CleanupVerified: true}}, v.err
		})
		if w.Code != v.code || strings.Contains(w.Body.String(), "secret") {
			t.Fatal(w.Code, w.Body.String())
		}
		if v.code == 200 {
			var out LookupResponse
			if e := json.Unmarshal(w.Body.Bytes(), &out); e != nil || out.Found != v.found || out.Ready || out.Scope != LookupScope {
				t.Fatal(out, e)
			}
		}
	}
}
func TestLookupClientValidatesScopeAndIdentity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-authenticated helper fixture")
	}
	for index, body := range []string{
		`{"version":1,"scope":"linux_smoke_history","ready":false,"operation_id":"` + smokeTestID + `","found":false}`,
		`{"version":1,"scope":"linux_smoke_only","ready":false,"operation_id":"` + smokeTestID + `","found":false}`,
		`{"version":1,"scope":"linux_smoke_history","ready":true,"operation_id":"` + smokeTestID + `","found":false}`,
		`{"version":1,"scope":"linux_smoke_history","ready":false,"operation_id":"` + smokeTestID + `","found":true}`,
	} {
		socket := fakeUnixHelper(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/v1/linux-smoke/receipts/"+smokeTestID || r.ContentLength != 0 {
				t.Error("unexpected lookup request")
			}
			w.Write([]byte(body))
		}))
		_, err := Lookup(context.Background(), socket, smokeTestID)
		if (err == nil) != (index == 0) {
			t.Fatal(index, err)
		}
	}
}
