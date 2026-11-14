package httpapi

import (
	"embed"
	"net/http"
	"strings"
)

// Pinned noVNC is served locally; see vendor/novnc/provenance.json and LICENSE.txt.
//
//go:embed vendor/novnc desktop_ui.js
var desktopAssets embed.FS

func serveDesktopAsset(w http.ResponseWriter, r *http.Request) bool {
	path := strings.TrimPrefix(r.URL.Path, "/")
	if path != "desktop-ui.js" && !strings.HasPrefix(path, "vendor/novnc/") {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return true
	}
	if path == "desktop-ui.js" {
		path = "desktop_ui.js"
	}
	data, err := desktopAssets.ReadFile(path)
	if err != nil {
		http.NotFound(w, r)
		return true
	}
	media := "text/plain; charset=utf-8"
	if strings.HasSuffix(path, ".js") {
		media = "text/javascript; charset=utf-8"
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
	return true
}
