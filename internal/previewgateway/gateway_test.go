package previewgateway

import (
	"context"
	"crypto/tls"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeAuthority struct {
	check       func() error
	attach      func() error
	authorize   func() error
	attachToken func(token string) error
	// commit fails the attachment after admit succeeded (the store's insert or
	// commit failing); the store then runs admit's release itself.
	commit func() error
	// discard runs inside DiscardPreviewAttachment (tests may panic in it).
	discard func()
	// admitAs overrides the owner the store passes to admit.
	admitAs                      *[2]string
	mu                           sync.Mutex
	consumed, attached, released int
	// discarded counts attachments deleted because their open never reached
	// a node; authorized counts AuthorizePreviewRequest calls.
	discarded, authorized int
	// created counts durable attachment rows (admit succeeded and committed).
	created int
	host    string
	a       machines.PreviewAttachment
}

func (f *fakeAuthority) ConsumePreviewTicket(_ context.Context, token, host string) (machines.PreviewSession, error) {
	f.mu.Lock()
	f.consumed++
	f.mu.Unlock()
	if !strings.HasPrefix(token, "secret-ticket") {
		return machines.PreviewSession{}, errUnavailable
	}
	return machines.PreviewSession{Token: "secret-cookie" + strings.TrimPrefix(token, "secret-ticket"), ExpectedHost: host, ExpiresAt: time.Now().Add(time.Minute), UserID: "user-a"}, nil
}

// AttachPreviewAdmitted mirrors the store: authenticate (attached counts every
// request that reached the authority), then admit, then create the row.
func (f *fakeAuthority) AttachPreviewAdmitted(_ context.Context, token, _ string, admit machines.PreviewAdmit) (machines.PreviewAttachment, error) {
	f.mu.Lock()
	f.attached++
	f.mu.Unlock()
	if f.attachToken != nil {
		if e := f.attachToken(token); e != nil {
			return machines.PreviewAttachment{}, e
		}
	}
	if f.attach != nil {
		if e := f.attach(); e != nil {
			return machines.PreviewAttachment{}, e
		}
	}
	user, project := f.a.UserID, f.a.Identity.Runtime.ProjectID
	if f.admitAs != nil {
		user, project = f.admitAs[0], f.admitAs[1]
	}
	release, e := admit(user, project, f.a.Identity.NodeID)
	if e != nil {
		return machines.PreviewAttachment{}, e
	}
	if f.commit != nil {
		if e := f.commit(); e != nil {
			release()
			return machines.PreviewAttachment{}, e
		}
	}
	f.mu.Lock()
	f.created++
	f.mu.Unlock()
	return f.a, nil
}
func (f *fakeAuthority) CheckPreviewAttachment(context.Context, string, string, string) (machines.PreviewAttachment, error) {
	if f.check != nil {
		if e := f.check(); e != nil {
			return machines.PreviewAttachment{}, e
		}
	}
	return f.a, nil
}
func (f *fakeAuthority) RenewPreviewAttachment(context.Context, string, string, string) (machines.PreviewAttachment, error) {
	return f.a, nil
}
func (f *fakeAuthority) AuthorizePreviewRequest(context.Context, string, string, guestpreview.Request) (executiongrant.Grant, error) {
	f.mu.Lock()
	f.authorized++
	f.mu.Unlock()
	if f.authorize != nil {
		if e := f.authorize(); e != nil {
			return executiongrant.Grant{}, e
		}
	}
	return executiongrant.Grant{}, nil
}
func (f *fakeAuthority) ReleasePreviewAttachment(context.Context, string, string, string) error {
	f.mu.Lock()
	f.released++
	f.mu.Unlock()
	return nil
}
func (f *fakeAuthority) DiscardPreviewAttachment(context.Context, string, string, string) error {
	if f.discard != nil {
		f.discard()
	}
	f.mu.Lock()
	f.discarded++
	f.mu.Unlock()
	return nil
}
func testGateway(t *testing.T) (*Gateway, *fakeAuthority, string) {
	t.Helper()
	p, e := previeworigin.New("https://control.test", "https://preview.test")
	if e != nil {
		t.Fatal(e)
	}
	host, _ := p.RouteHost(strings.Repeat("a", 32), strings.Repeat("b", 32), "key")
	f := &fakeAuthority{}
	return &Gateway{ctx: context.Background(), policy: p, store: f, broker: previewrelay.New(context.Background()), slots: newSlots(streamlimit.DefaultShares())}, f, host
}
func TestBootstrapStrictCookieLandingNoURLSecret(t *testing.T) {
	g, f, host := testGateway(t)
	r := httptest.NewRequest("POST", "https://"+host+BootstrapPath, strings.NewReader("token=secret-ticket"))
	r.URL.Scheme = ""
	r.URL.Host = ""
	r.RequestURI = BootstrapPath
	r.Header.Set("Origin", "https://control.test")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 200 || f.consumed != 1 {
		t.Fatal(w.Code)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != CookieName || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Domain != "" || cookies[0].Path != "/" {
		t.Fatal("unsafe cookie")
	}
	if strings.Contains(w.Body.String(), "secret") || w.Header().Get("Location") != "" || !strings.Contains(w.Body.String(), "location.replace('/')") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "nonce-") {
		t.Fatal("unsafe bootstrap")
	}
}
func TestIngressRejectsBeforeAttachment(t *testing.T) {
	for _, scenario := range []string{"anonymous", "wrong-host", "wrong-sni", "cross-site", "same-site", "foreign-origin", "connect", "websocket-origin", "service-worker"} {
		t.Run(scenario, func(t *testing.T) {
			g, f, host := testGateway(t)
			r := httptest.NewRequest("GET", "https://"+host+"/", nil)
			r.URL.Scheme = ""
			r.URL.Host = ""
			r.RequestURI = "/"
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.AddCookie(&http.Cookie{Name: CookieName, Value: "cookie"})
			switch scenario {
			case "anonymous":
				r.Header.Del("Cookie")
			case "wrong-host":
				r.Host = "elsewhere.test"
			case "wrong-sni":
				r.TLS = &tls.ConnectionState{ServerName: "elsewhere.test"}
			case "same-site":
				r.Header.Set("Sec-Fetch-Site", "same-site")
			case "cross-site":
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			case "foreign-origin":
				r.Header.Set("Origin", "https://evil.test")
			case "connect":
				r.Method = "CONNECT"
			case "service-worker":
				r.Header.Set("Sec-Fetch-Dest", "serviceworker")
			case "websocket-origin":
				r.Header.Set("Upgrade", "websocket")
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code < 400 || f.attached != 0 {
				t.Fatal(w.Code, f.attached)
			}
		})
	}
}
func TestHeadersAndHostileCookiePolicy(t *testing.T) {
	h := http.Header{"Authorization": {"secret"}, "Forwarded": {"secret"}, "X-Forwarded-Host": {"secret"}, "X-Shapebox-Operation": {"secret"}, "Cookie": {CookieName + "=secret; app=value; shapebox-session=secret"}}
	stripRequest(h)
	if h.Get("Authorization") != "" || h.Get("Forwarded") != "" || h.Get("X-Forwarded-Host") != "" || h.Get("X-Shapebox-Operation") != "" || h.Get("Cookie") != "app=value" {
		t.Fatal(h)
	}
	for _, cookie := range []string{"app=x; Domain=preview.test", CookieName + "=stolen; Secure; Path=/", "broken"} {
		r := &http.Response{Header: http.Header{"Set-Cookie": {cookie}}}
		if sanitizeResponse(r) == nil {
			t.Fatal(cookie)
		}
	}
	if sanitizeResponse(&http.Response{Header: http.Header{"Set-Cookie": {"app=x; Secure; Path=/"}}}) != nil {
		t.Fatal("valid host cookie refused")
	}
}

func TestAmbiguousPreviewMetadataRefusedBeforeAuthority(t *testing.T) {
	for name, values := range map[string][]string{
		"Sec-Fetch-Site": {"same-origin", "cross-site"},
		"Sec-Fetch-Dest": {"document", "serviceworker"},
		"Service-Worker": {"", "script"},
		"Origin":         {""},
	} {
		t.Run(name, func(t *testing.T) {
			g, f, host := testGateway(t)
			r := previewRequest(host, "192.0.2.9:1", "cookie")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header[name] = values
			w := serveGateway(g, r)
			if w.Code != http.StatusForbidden || f.attached != 0 || f.authorized != 0 {
				t.Fatalf("status %d, attach %d, authorize %d", w.Code, f.attached, f.authorized)
			}
		})
	}
}
