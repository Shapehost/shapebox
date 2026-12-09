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

func TestFileStreamAssetsBoundaries(t *testing.T) {
	cfg := config.Config{Listen: "127.0.0.1:8080", ExternalOrigin: "http://127.0.0.1:8080", DatabaseURLFile: "/unused", DevLoopback: true}
	h, err := New(auth.NewService(&sql.DB{}), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if h.(*Handler).fileStreamBroker != nil {
		t.Fatal("UI enabled transport")
	}
	for _, path := range []string{"/file-stream-controller.js", "/file-stream-ui.js", "/android-ui.js"} {
		req := httptest.NewRequest(http.MethodGet, cfg.ExternalOrigin+path, nil)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != 200 || rr.Body.Len() == 0 || rr.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/javascript") {
			t.Fatal("asset boundary", path, rr.Code)
		}
		for _, variant := range []string{"host", "origin", "query"} {
			req = httptest.NewRequest(http.MethodGet, cfg.ExternalOrigin+path, nil)
			expected := 400
			switch variant {
			case "host":
				req.Host = "foreign.invalid"
			case "origin":
				req.Header.Set("Origin", "https://foreign.invalid")
				expected = 403
			case "query":
				req.URL.RawQuery = "ticket=forbidden"
			}
			rr = httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code != expected {
				t.Fatal("asset request boundary", variant, rr.Code)
			}
		}
		req = httptest.NewRequest(http.MethodPost, cfg.ExternalOrigin+path, nil)
		rr = httptest.NewRecorder()
		if !serveFileStreamAsset(rr, req) || rr.Code != 405 || rr.Body.Len() != 0 {
			t.Fatal("asset mutation accepted")
		}
	}
	rr := httptest.NewRecorder()
	if serveFileStreamAsset(rr, httptest.NewRequest(http.MethodGet, "http://localhost/file_stream_controller.js", nil)) {
		t.Fatal("unlisted asset exposed")
	}
}
