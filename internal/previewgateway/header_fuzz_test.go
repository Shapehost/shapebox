package previewgateway

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func reservedCookie(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(lower, "__host-shapebox") || strings.HasPrefix(lower, "shapebox") || strings.HasPrefix(lower, "__host-agents-") || strings.HasPrefix(lower, "agents-cloud")
}

// FuzzSanitizeResponse feeds a guest's HTTP response head, as the preview
// transport reads it (at most 16 KiB of headers), to sanitizeResponse, the
// gateway's ModifyResponse hook. Properties: no panic; an accepted response
// sets no cookie with a Domain or a reserved name, by any spelling, and keeps
// none of the stripped headers under any casing.
func FuzzSanitizeResponse(f *testing.F) {
	for _, s := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nSet-Cookie: a=b; Path=/; Secure\r\n\r\n",
		"HTTP/1.1 200 OK\r\nSet-Cookie: a=b; Domain=preview.test\r\n\r\n",
		"HTTP/1.1 200 OK\r\nSet-Cookie: __Host-shapebox-session=x\r\nSet-Cookie: Shapebox=1\r\n\r\n",
		"HTTP/1.1 200 OK\r\nClear-Site-Data: \"*\"\r\nalt-svc: h3=\":443\"\r\nWWW-Authenticate: Basic\r\nService-Worker-Allowed: /\r\n\r\n",
		"HTTP/1.1 302 Found\r\nLocation: https://evil.test/\r\nSet-Cookie: a=b;  domain = .test\r\n\r\n",
	} {
		f.Add([]byte(s))
	}
	req := httptest200Request()
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 16<<10 {
			return
		}
		r, e := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), req)
		if e != nil {
			return
		}
		defer r.Body.Close()
		values := append([]string(nil), r.Header.Values("Set-Cookie")...)
		if sanitizeResponse(r) != nil {
			return
		}
		for _, raw := range values {
			c, e := http.ParseSetCookie(raw)
			if e != nil || c.Domain != "" || reservedCookie(c.Name) {
				t.Fatalf("forwarded Set-Cookie %q", raw)
			}
			// A browser reads the attributes itself: no non-empty Domain
			// attribute in any spelling may reach it (an empty one is
			// ignored, RFC 6265 section 5.2.3).
			for _, attr := range strings.Split(raw, ";")[1:] {
				k, v, _ := strings.Cut(attr, "=")
				if strings.EqualFold(strings.TrimSpace(k), "domain") && strings.TrimSpace(v) != "" {
					t.Fatalf("forwarded a Domain attribute: %q", raw)
				}
			}
		}
		for k := range r.Header {
			for _, stripped := range []string{"Clear-Site-Data", "Service-Worker-Allowed", "Alt-Svc", "Proxy-Authenticate", "WWW-Authenticate"} {
				if strings.EqualFold(k, stripped) {
					t.Fatalf("forwarded %s as %q", stripped, k)
				}
			}
		}
	})
}

func httptest200Request() *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "http://guest/", nil)
	return r
}

// FuzzStripRequest feeds a browser's request head to stripRequest, which
// removes the platform's credentials and forwarding headers before the
// request reaches the guest. Properties: no panic; no authorization,
// forwarding, X-Agents- or X-Shapebox- header survives under any casing; and no cookie
// with a reserved name reaches the guest, however the guest splits the
// Cookie header.
func FuzzStripRequest(f *testing.F) {
	for _, s := range []string{
		"GET / HTTP/1.1\r\nHost: a\r\nCookie: a=b; __Host-shapebox-session=x; shapebox-csrf=y\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer x\r\nX-Forwarded-For: 1.2.3.4\r\nx-agents-node: n\r\nx-shapebox-operation: o\r\nForwarded: for=1\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: a\r\nCookie: a=b\r\nCookie: __HOST-SHAPEBOX-x=1\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: a\r\nCookie: a=\"b; __Host-shapebox-s=1\"\r\n\r\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64<<10 {
			return
		}
		r, e := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
		if e != nil {
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<16))
		stripRequest(r.Header)
		for k := range r.Header {
			lower := strings.ToLower(k)
			if lower == "authorization" || lower == "proxy-authorization" || lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-agents-") || strings.HasPrefix(lower, "x-shapebox-") {
				t.Fatalf("forwarded %q", k)
			}
		}
		for _, line := range r.Header.Values("Cookie") {
			for _, part := range strings.Split(line, ";") {
				name, _, _ := strings.Cut(part, "=")
				if reservedCookie(strings.Trim(name, " \t\"")) {
					t.Fatalf("forwarded reserved cookie in %q", line)
				}
			}
		}
	})
}
