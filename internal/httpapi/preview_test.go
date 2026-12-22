package httpapi

import (
	"context"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPreviewDisabledAndCSPIsolation(t *testing.T) {
	policy, e := previeworigin.New("https://console.control.test", "https://apps.preview.test:9443")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := &Handler{host: "console.control.test", origin: "https://console.control.test"}
	request := httptest.NewRequest("GET", "https://wrong.test/v1/nodes/preview-data", nil)
	before := httptest.NewRecorder()
	h.ServeHTTP(before, request)
	legacy := before.Header().Get("Content-Security-Policy")
	if !strings.HasSuffix(legacy, "form-action 'self'") {
		t.Fatal(legacy)
	}
	h.previewPolicy = &policy
	h.previewBroker = previewrelay.New(ctx)
	after := httptest.NewRecorder()
	h.ServeHTTP(after, request)
	if after.Header().Get("Content-Security-Policy") != legacy+" https://*.apps.preview.test:9443" {
		t.Fatal("unexpected CSP expansion")
	}
	if after.Code != 400 {
		t.Fatal("dashboard host gate relaxed")
	}
	h.previewBroker = nil
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "https://console.control.test/v1/nodes/preview-data", nil)
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatal("disabled route", w.Code)
	}
}

func TestPreviewAssetExactLocalRoute(t *testing.T) {
	for _, path := range []string{"/preview-ui.js", "/preview-ui.js/extra", "/assets/preview-ui.js"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", path, nil)
		ok := servePreviewAsset(w, r)
		if ok != (path == "/preview-ui.js") {
			t.Fatal(path)
		}
		if ok && (w.Code != 200 || w.Body.Len() == 0 || w.Header().Get("Content-Type") != "text/javascript; charset=utf-8") {
			t.Fatal("asset response")
		}
	}
}

func TestPreviewReferrerPolicyOnlyEnabledDocuments(t *testing.T) {
	policy, err := previeworigin.New("https://console.control.test", "https://apps.preview.test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, enabled := range []bool{false, true} {
		h := &Handler{host: "console.control.test", origin: "https://console.control.test"}
		if enabled {
			h.previewPolicy = &policy
			h.previewBroker = previewrelay.New(ctx)
		}
		for _, path := range []string{"/", "/login", "/setup", "/app.js", "/healthz", "/preview-ui.js"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "https://console.control.test"+path, nil))
			want := "no-referrer"
			if enabled && (path == "/" || path == "/login" || path == "/setup") {
				want = "strict-origin"
			}
			if w.Code != 200 || w.Header().Get("Referrer-Policy") != want {
				t.Fatalf("enabled=%v path=%s status=%d policy=%s", enabled, path, w.Code, w.Header().Get("Referrer-Policy"))
			}
		}
	}
}

func TestPreviewRelayStartup(t *testing.T) {
	ctx := t.Context()
	policy, err := previeworigin.New("https://console.control.test", "https://apps.preview.test:9443")
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{
		secure: true, origin: policy.DashboardOrigin(), machines: &machines.Store{},
		shares: streamlimit.DefaultShares(),
		revocations: &nodeRevocations{load: func(context.Context) ([][32]byte, bool, error) {
			return nil, true, nil
		}},
	}
	b := previewrelay.New(ctx)
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if EnableCustomerPreviewRelay(h, b, ctx, &policy, nil) == nil ||
		EnablePreviewRelay(h, b, stopped, &policy) == nil ||
		EnablePreviewRelay((*Handler)(nil), b, ctx, &policy) == nil {
		t.Fatal("invalid startup accepted")
	}
	if h.previewBroker != nil || h.previewPolicy != nil || h.previewContext != nil ||
		h.previewControlSlots != nil || h.previewDataSlots != nil || h.previewManagementSlots != nil {
		t.Fatal("failed startup configured a relay")
	}
	if err := EnablePreviewRelay(h, b, ctx, &policy); err != nil {
		t.Fatal(err)
	}
	want := policy
	policy = previeworigin.Policy{}
	if *h.previewPolicy != want {
		t.Fatal("startup retained mutable caller policy")
	}
	if EnablePreviewRelay(h, b, ctx, &want) == nil {
		t.Fatal("replaced existing shared relay")
	}
}
