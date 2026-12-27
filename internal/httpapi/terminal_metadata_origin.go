package httpapi

import (
	"net/http"

	"github.com/shapehost/shapebox/internal/auth"
)

// Ordinary same-origin browser fetches omit Origin on GET. Only the
// authenticated metadata read may use browser fetch metadata together
// with possession of the session CSRF token. Socket admission is separate.
func (h *Handler) terminalRequestOrigin(r *http.Request, parts []string) bool {
	origins := r.Header.Values("Origin")
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(sites) > 1 || len(sites) == 1 && sites[0] == "cross-site" {
		return false
	}
	if len(origins) != 0 {
		return len(origins) == 1 && origins[0] == h.origin && h.origin != ""
	}
	if !h.secure || r.TLS == nil || r.Host != h.host || r.Method != http.MethodGet ||
		len(parts) != 5 || parts[0] == "" || parts[2] == "" || parts[4] == "" ||
		len(r.Header.Values("Upgrade")) != 0 || len(sites) != 1 || sites[0] != "same-origin" {
		return false
	}
	mode, dest, csrf := r.Header.Values("Sec-Fetch-Mode"), r.Header.Values("Sec-Fetch-Dest"), r.Header.Values("X-CSRF-Token")
	cookies := r.CookiesNamed(h.cookie)
	return len(mode) == 1 && mode[0] == "cors" && len(dest) == 1 && dest[0] == "empty" &&
		len(csrf) == 1 && len(cookies) == 1 && cookies[0].Value != "" &&
		auth.ValidateCSRF(cookies[0].Value, csrf[0])
}
