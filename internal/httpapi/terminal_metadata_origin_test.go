package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
)

func TestTerminalMetadataOrigin(t *testing.T) {
	const origin = "https://control.example"
	const path = "/v1/projects/project/machines/machine/terminals/terminal"
	token, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	other, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"same origin", "explicit", "post", "ticket", "attach", "upgrade", "cross site", "same site", "none", "no site", "duplicate site", "wrong mode", "no mode", "duplicate mode", "navigation", "duplicate dest", "no dest", "no csrf", "other csrf", "duplicate csrf", "malformed session", "no cookie", "duplicate cookie", "empty origin", "duplicate origin", "wrong origin", "host", "tls", "insecure"} {
		t.Run(name, func(t *testing.T) {
			h := &Handler{secure: true, host: "control.example", origin: origin, cookie: "__Host-shapebox"}
			r := httptest.NewRequest(http.MethodGet, origin+path, nil)
			cookie := &http.Cookie{Name: h.cookie, Value: token}
			r.AddCookie(cookie)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Sec-Fetch-Mode", "cors")
			r.Header.Set("Sec-Fetch-Dest", "empty")
			r.Header.Set("X-CSRF-Token", auth.CSRF(token))
			switch name {
			case "explicit":
				r.Header = http.Header{"Origin": {origin}}
			case "post":
				r.Method = http.MethodPost
			case "ticket":
				r.URL.Path += "/tickets"
			case "attach":
				r.URL.Path += "/attach"
			case "upgrade":
				r.Header.Set("Upgrade", "websocket")
			case "cross site":
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			case "same site":
				r.Header.Set("Sec-Fetch-Site", "same-site")
			case "none":
				r.Header.Set("Sec-Fetch-Site", "none")
			case "no site":
				r.Header.Del("Sec-Fetch-Site")
			case "duplicate site":
				r.Header.Add("Sec-Fetch-Site", "cross-site")
			case "wrong mode":
				r.Header.Set("Sec-Fetch-Mode", "no-cors")
			case "no mode":
				r.Header.Del("Sec-Fetch-Mode")
			case "duplicate mode":
				r.Header.Add("Sec-Fetch-Mode", "cors")
			case "navigation":
				r.Header.Set("Sec-Fetch-Dest", "document")
			case "duplicate dest":
				r.Header.Add("Sec-Fetch-Dest", "empty")
			case "no dest":
				r.Header.Del("Sec-Fetch-Dest")
			case "no csrf":
				r.Header.Del("X-CSRF-Token")
			case "other csrf":
				r.Header.Set("X-CSRF-Token", auth.CSRF(other))
			case "duplicate csrf":
				r.Header.Add("X-CSRF-Token", auth.CSRF(token))
			case "malformed session":
				r.Header.Set("Cookie", h.cookie+"=invalid")
				r.Header.Set("X-CSRF-Token", "")
			case "no cookie":
				r.Header.Del("Cookie")
			case "duplicate cookie":
				r.AddCookie(cookie)
			case "empty origin":
				r.Header.Set("Origin", "")
			case "duplicate origin":
				r.Header.Add("Origin", origin)
				r.Header.Add("Origin", origin)
			case "wrong origin":
				r.Header.Set("Origin", "https://foreign.example")
			case "host":
				r.Host = "foreign.example"
			case "tls":
				r.TLS = nil
			case "insecure":
				h.secure = false
			}
			parts, ok := terminalPath(r.URL.Path)
			if !ok || h.terminalRequestOrigin(r, parts) != (name == "same origin" || name == "explicit") {
				t.Fatal("wrong origin decision")
			}
		})
	}
}
