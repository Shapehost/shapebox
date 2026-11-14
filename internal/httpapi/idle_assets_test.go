package httpapi

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIdleAssetAndDashboardWakeIsolation(t *testing.T) {
	r := httptest.NewRequest("GET", "/idle-ui.js", nil)
	w := httptest.NewRecorder()
	if !serveIdleAsset(w, r) || w.Code != 200 || !strings.Contains(w.Body.String(), "wakeForAccess") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing idle asset")
	}
	r.Method = "POST"
	w = httptest.NewRecorder()
	if !serveIdleAsset(w, r) || w.Code != 405 {
		t.Fatal("mutation asset accepted")
	}
	if !strings.Contains(page, `src="/idle-ui.js"`) || !strings.Contains(script, "openTerminalPanel(m,true):openPreviewPanel(m,true)") {
		t.Fatal("dashboard integration missing")
	}
}
