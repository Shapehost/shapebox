package httpapi

import (
	"embed"
	"net/http"
)

// Assets are committed and served locally; building the control plane needs no npm.
//
//go:embed vendor/xterm.js vendor/xterm.css vendor/addon-fit.js terminal_controller.js terminal_ui.js
var terminalAssets embed.FS

func serveTerminalAsset(w http.ResponseWriter, r *http.Request) bool {
	var file, media string
	switch r.URL.Path {
	case "/vendor/xterm.js":
		file, media = "vendor/xterm.js", "text/javascript; charset=utf-8"
	case "/vendor/addon-fit.js":
		file, media = "vendor/addon-fit.js", "text/javascript; charset=utf-8"
	case "/vendor/xterm.css":
		file, media = "vendor/xterm.css", "text/css; charset=utf-8"
	case "/terminal-controller.js":
		file, media = "terminal_controller.js", "text/javascript; charset=utf-8"
	case "/terminal-ui.js":
		file, media = "terminal_ui.js", "text/javascript; charset=utf-8"
	default:
		return false
	}
	data, err := terminalAssets.ReadFile(file)
	if err != nil {
		failure(w, 500, "asset_unavailable")
		return true
	}
	w.Header().Set("Content-Type", media)
	w.Write(data)
	return true
}
