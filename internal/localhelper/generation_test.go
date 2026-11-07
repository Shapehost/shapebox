package localhelper

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGenerationRejectsBodyQueryAndMethod(t *testing.T) {
	for _, v := range []struct{ method, path, body string }{{"POST", "/v1/linux-smoke/generation", ""}, {"GET", "/v1/linux-smoke/generation?x=y", ""}, {"GET", "/v1/linux-smoke/generation", "{}"}} {
		called := false
		r := httptest.NewRequest(v.method, v.path, strings.NewReader(v.body))
		w := httptest.NewRecorder()
		serveGeneration(w, r, func(context.Context) (hostruntime.GenerationObservation, error) {
			called = true
			return hostruntime.GenerationObservation{}, nil
		})
		if w.Code != 400 || called {
			t.Fatal("invalid request observed host")
		}
	}
	w := httptest.NewRecorder()
	serveGeneration(w, httptest.NewRequest("GET", "/v1/linux-smoke/generation", nil), nil)
	if w.Code != 404 {
		t.Fatal(w.Code)
	}
}
func TestGenerationNeverReturnsInvalidObservation(t *testing.T) {
	w := httptest.NewRecorder()
	serveGeneration(w, httptest.NewRequest("GET", "/v1/linux-smoke/generation", nil), func(context.Context) (hostruntime.GenerationObservation, error) {
		return hostruntime.GenerationObservation{Ready: true}, nil
	})
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}
