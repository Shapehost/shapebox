package httpapi

import (
	_ "embed"
	"net/http"
)

//go:embed preview_ui.js
var previewUI []byte

func servePreviewAsset(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/preview-ui.js" {
		return false
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return true
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(previewUI)
	return true
}
