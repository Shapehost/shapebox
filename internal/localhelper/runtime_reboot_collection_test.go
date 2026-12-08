package localhelper

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestRebootCollectionRouteRefusesWithoutExactAuthority(t *testing.T) {
	disabled := &runtimeHandler{}
	w := httptest.NewRecorder()
	disabled.serveRebootCollection(w, httptest.NewRequest(http.MethodPost, rebootCollectionPath, strings.NewReader("{}")))
	if w.Code != 404 {
		t.Fatal("disabled recovery served collection", w.Code)
	}
	h := &runtimeHandler{rebootRecovery: &hostruntime.RebootRecoveryPolicy{}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
		t.Fatal("generation observed before authority validation")
		return hostruntime.GenerationObservation{}, nil
	}}
	for name, r := range map[string]*http.Request{
		"method":       httptest.NewRequest(http.MethodGet, rebootCollectionPath, nil),
		"query":        httptest.NewRequest(http.MethodPost, rebootCollectionPath+"?x=1", strings.NewReader("{}")),
		"unknown":      httptest.NewRequest(http.MethodPost, rebootCollectionPath, strings.NewReader(`{"extra":1}`)),
		"empty":        httptest.NewRequest(http.MethodPost, rebootCollectionPath, strings.NewReader(`{}`)),
		"trailing":     httptest.NewRequest(http.MethodPost, rebootCollectionPath, strings.NewReader(`{}{}`)),
		"content-type": httptest.NewRequest(http.MethodPost, rebootCollectionPath, strings.NewReader(`{}`)),
	} {
		if name != "content-type" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		h.serveRebootCollection(w, r)
		if w.Code != 400 {
			t.Fatal(name, w.Code)
		}
	}
	if _, e := RuntimeRebootCollection(context.Background(), "/nonexistent.sock", hostruntime.RebootCollectionExecution{}); e == nil {
		t.Fatal("invalid execution sent to helper")
	}
}
