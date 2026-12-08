package localhelper

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFenceRejectsInvalidRequestsBeforeMutation(t *testing.T) {
	for _, v := range []struct{ method, path, media, body string }{
		{"GET", "/v1/linux-smoke/fence", "application/json", `{"operation_id":"` + smokeTestID + `"}`},
		{"POST", "/v1/linux-smoke/fence?", "application/json", `{"operation_id":"` + smokeTestID + `"}`},
		{"POST", "/v1/linux-smoke/fence", "text/plain", `{"operation_id":"` + smokeTestID + `"}`},
		{"POST", "/v1/linux-smoke/fence", "application/json", `{"operation_id":"` + smokeTestID + `","force":true}`},
		{"POST", "/v1/linux-smoke/fence", "application/json", `{"operation_id":"../owned"}`},
		{"POST", "/v1/linux-smoke/fence", "application/json", `{"operation_id":"` + smokeTestID + `"} {}`},
		{"POST", "/v1/linux-smoke/fence", "application/json", strings.Repeat(" ", 1025)},
	} {
		r := httptest.NewRequest(v.method, v.path, strings.NewReader(v.body))
		r.Header.Set("Content-Type", v.media)
		w := httptest.NewRecorder()
		called := false
		serveFence(w, r, func(context.Context, string) (hostruntime.FenceReceipt, error) {
			called = true
			return hostruntime.FenceReceipt{}, nil
		})
		if w.Code != 400 || called {
			t.Fatal(v, w.Code, called)
		}
	}
}
func TestFenceResponseAndPrivateFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		r := httptest.NewRequest("POST", "/v1/linux-smoke/fence", strings.NewReader(`{"operation_id":"`+smokeTestID+`"}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		serveFence(w, r, func(context.Context, string) (hostruntime.FenceReceipt, error) {
			if fail {
				return hostruntime.FenceReceipt{}, errors.New("secret private path")
			}
			return hostruntime.FenceReceipt{Version: 1, Scope: "linux_smoke_fence", OperationID: smokeTestID, ProfileSHA256: strings.Repeat("a", 64), CreatedAt: time.Now().UTC()}, nil
		})
		if fail {
			if w.Code != 409 || strings.Contains(w.Body.String(), "secret") {
				t.Fatal(w.Code, w.Body.String())
			}
		} else if w.Code != 200 || !strings.Contains(w.Body.String(), `"ready":false`) {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}
