package httpapi

import (
	_ "embed"
	"net/http"
)

//go:embed idle_ui.js
var idleUI []byte

func serveIdleAsset(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != "/idle-ui.js" {
		return false
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(405)
		return true
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(idleUI)
	return true
}
