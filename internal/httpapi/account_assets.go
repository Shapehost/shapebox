package httpapi

import (
	"embed"
	"net/http"
)

//go:embed account_ui.js membership_ui.js
var accountAssets embed.FS

func serveAccountAsset(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != "GET" || r.URL.Path != "/account-ui.js" {
		return false
	}
	b, _ := accountAssets.ReadFile("account_ui.js")
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write(b)
	w.Write([]byte("\n"))
	memberships, _ := accountAssets.ReadFile("membership_ui.js")
	w.Write(memberships)
	return true
}
