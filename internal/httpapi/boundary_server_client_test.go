package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

func requireServerClientRefusal(t *testing.T, h http.Handler, r *http.Request, status int, code string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status || strings.TrimSpace(w.Body.String()) != `{"error":"`+code+`"}` {
		t.Fatalf("want %d %s, got status %d (response withheld)", status, code, w.Code)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Upgrade") != "" {
		t.Fatal("refusal must be uncacheable and must not set a cookie or upgrade")
	}
}

// Socket routes run before normal HTTP session dispatch. Exercise the full
// handler with the relays present so a disabled route cannot mask a bypass.
func TestServerClientHeaderCannotAuthorizeSocket(t *testing.T) {
	const origin = "https://control.example"
	ctx := t.Context()
	h := &Handler{
		origin: origin, host: "control.example", secure: true, cookie: "__Host-shapebox",
		terminalBroker: terminalrelay.New(ctx), terminalContext: ctx,
		desktopBroker: desktoprelay.New(ctx), desktopContext: ctx,
		fileStreamBroker: filestreamrelay.New(ctx), fileStreamContext: ctx,
		previewBroker: previewrelay.New(ctx), previewContext: ctx,
	}
	defer h.terminalBroker.Close()
	for _, tc := range []struct{ path, protocol string }{
		{"terminals/t/attach", terminalProtocol},
		{"desktops/d/attach", desktoprelay.BrowserProtocol},
		{"file-transfers/f/stream", filestreamrelay.BrowserProtocol},
	} {
		t.Run(tc.path, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, origin+"/v1/projects/p/machines/m/"+tc.path, nil)
			r.Header.Set("Authorization", "Bearer synthetic")
			r.Header.Set("Sec-WebSocket-Protocol", tc.protocol)
			requireServerClientRefusal(t, h, r, 403, "invalid_origin")
			r.Header.Set("Origin", origin)
			requireServerClientRefusal(t, h, r, 401, "unauthorized")
			r.URL.RawQuery = "ticket="
			requireServerClientRefusal(t, h, r, 400, "query_not_supported")
		})
	}
	for _, tc := range []struct{ path, protocol string }{
		{"terminal-relay", "shapebox-node-terminal-v1"},
		{"desktop-relay", desktoprelay.ControlProtocol},
		{"desktop-data", desktoprelay.DataProtocol},
		{"file-stream-relay", filestreamrelay.ControlProtocol},
		{"file-stream-data", filestreamrelay.DataProtocol},
		{"preview-relay", previewrelay.ControlProtocol},
		{"preview-data", previewrelay.DataProtocol},
	} {
		t.Run(tc.path, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, origin+"/v1/nodes/"+tc.path, nil)
			r.Header.Set("Authorization", "Bearer synthetic")
			r.Header.Set("Sec-WebSocket-Protocol", tc.protocol)
			requireServerClientRefusal(t, h, r, 401, "node_identity_required")
		})
	}
}
