package previewgateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
)

// platformCookieNames are the platform's cookies (internal/httpapi: the
// session, OIDC and dev cookies; this package: the preview cookie) in the
// spellings a guest could try, and the pre-rename names, which the gateway
// still reserves (rename slice R6).
var platformCookieNames = []string{
	"__Host-shapebox", "__Host-shapebox-oidc", "__Host-shapebox-preview", "shapebox-dev",
	"__HOST-SHAPEBOX", "__host-Shapebox-OIDC", "__Host-ShapeBox-Preview", "SHAPEBOX-DEV", "Shapebox", "__Host-shapebox-csrf",
	"__Host-agents-cloud", "__Host-agents-cloud-oidc", "__Host-agents-cloud-preview", "agents-cloud-dev",
	"__HOST-AGENTS-CLOUD-PREVIEW", "Agents-Cloud-Dev", "__Host-agents-other",
}

// platformGuest sets the cookie named by ?n= on /set and echoes the request
// header names and cookie names it received on /echo.
func platformGuest() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/set":
			w.Header().Add("Set-Cookie", r.URL.Query().Get("n")+"=guest-overwrite; Path=/; Secure; HttpOnly; SameSite=Strict")
			io.WriteString(w, "guest-marker")
		case "/echo":
			var echo struct{ Headers, Cookies []string }
			for k := range r.Header {
				echo.Headers = append(echo.Headers, strings.ToLower(k))
			}
			for _, c := range r.Cookies() {
				echo.Cookies = append(echo.Cookies, c.Name)
			}
			sort.Strings(echo.Headers)
			json.NewEncoder(w).Encode(echo)
		default:
			http.NotFound(w, r)
		}
	})
}

// SEC-08 through the real gateway: a guest answer that sets any platform
// cookie, in any case, old name or new, is refused whole (502, no
// Set-Cookie reaches the browser); the guest's own cookie still passes.
func TestPlatformCookiesGuestCannotSet(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client, base, _ := proxiedGateway(t, ctx, platformGuest())
	get := func(name string) *http.Response {
		req, _ := http.NewRequestWithContext(ctx, "GET", base+"/set?n="+url.QueryEscape(name), nil)
		req.AddCookie(&http.Cookie{Name: CookieName, Value: "private"})
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(name, e)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	for _, name := range platformCookieNames {
		if resp := get(name); resp.StatusCode != http.StatusBadGateway || len(resp.Header.Values("Set-Cookie")) != 0 {
			t.Errorf("guest set %q: %d %q", name, resp.StatusCode, resp.Header.Values("Set-Cookie"))
		}
	}
	if resp := get("app"); resp.StatusCode != 200 || len(resp.Header.Values("Set-Cookie")) != 1 || !strings.HasPrefix(resp.Header.Get("Set-Cookie"), "app=guest-overwrite") {
		t.Fatalf("guest cookie refused: %d %q", resp.StatusCode, resp.Header.Values("Set-Cookie"))
	}
}

// The browser's platform cookies and the platform's request headers never
// reach the guest; its own cookie does.
func TestPlatformCredentialsNotForwarded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client, base, _ := proxiedGateway(t, ctx, platformGuest())
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/echo", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "private"})
	for _, name := range platformCookieNames {
		if name != CookieName {
			req.AddCookie(&http.Cookie{Name: name, Value: "secret"})
		}
	}
	req.AddCookie(&http.Cookie{Name: "app", Value: "own"})
	for _, h := range []string{"Authorization", "Proxy-Authorization", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host",
		"X-Shapebox-Request", "X-Shapebox-Operation", "X-Shapebox-VMM-Exit", "X-Shapebox-Failure-Cause", "x-SHAPEBOX-anything", "X-Agents-Node"} {
		req.Header.Set(h, "secret")
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	var echo struct{ Headers, Cookies []string }
	if e = json.NewDecoder(resp.Body).Decode(&echo); e != nil || resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode, e)
	}
	for _, h := range echo.Headers {
		if h == "authorization" || h == "proxy-authorization" || h == "forwarded" || h == "x-forwarded-for" || h == "x-forwarded-host" || strings.HasPrefix(h, "x-shapebox-") || strings.HasPrefix(h, "x-agents-") {
			t.Errorf("header %s reached the guest", h)
		}
	}
	if len(echo.Cookies) != 1 || echo.Cookies[0] != "app" {
		t.Errorf("guest received cookies %q, want only its own", echo.Cookies)
	}
}
