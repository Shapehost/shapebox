package httpapi

import (
	"database/sql"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTerminalAssetsUseSameOriginBoundary(t *testing.T) {
	cfg := config.Config{Listen: "127.0.0.1:8080", ExternalOrigin: "http://127.0.0.1:8080", DatabaseURLFile: "/unused", DevLoopback: true}
	h, err := New(auth.NewService(&sql.DB{}), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/vendor/xterm.js", "/vendor/addon-fit.js", "/vendor/xterm.css", "/terminal-controller.js", "/terminal-ui.js", "/desktop-ui.js", "/vendor/novnc/core/rfb.js", "/vendor/novnc/vendor/pako/lib/zlib/inflate.js"} {
		t.Run(path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, cfg.ExternalOrigin+path, nil)
			response := httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if response.Code != 200 || response.Body.Len() == 0 {
				t.Fatal("asset unavailable", response.Code)
			}
			expected := "text/javascript"
			if strings.HasSuffix(path, ".css") {
				expected = "text/css"
			}
			if !strings.HasPrefix(response.Header().Get("Content-Type"), expected) || response.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("asset type boundary missing")
			}
			if strings.Contains(response.Body.String(), "sourceMappingURL=") {
				t.Fatal("unserved source map advertised")
			}
			request.Host = "foreign.invalid"
			response = httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if response.Code != 400 {
				t.Fatal("foreign host accepted")
			}
			request = httptest.NewRequest(http.MethodGet, cfg.ExternalOrigin+path+"?token=forbidden", nil)
			response = httptest.NewRecorder()
			h.ServeHTTP(response, request)
			if response.Code != 400 {
				t.Fatal("credential query accepted")
			}
		})
	}
}
