package httpapi

import (
	"embed"
	"net/http"
)

// Local modules require no external CDN or build-time package installation.
//
//go:embed file_stream_controller.js file_stream_ui.js android_ui.js
var fileStreamAssets embed.FS

func serveFileStreamAsset(w http.ResponseWriter, r *http.Request) bool {
	var file string
	switch r.URL.Path {
	case "/android-ui.js":
		file = "android_ui.js"
	case "/file-stream-controller.js":
		file = "file_stream_controller.js"
	case "/file-stream-ui.js":
		file = "file_stream_ui.js"
	default:
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return true
	}
	data, err := fileStreamAssets.ReadFile(file)
	if err != nil {
		failure(w, 500, "asset_unavailable")
		return true
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
	return true
}
