// Package previewgateway serves authenticated tenant applications on a separate origin.
package previewgateway

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"
)

const CookieName = "__Host-shapebox-preview"
const BootstrapPath = "/_agents/bootstrap"
const maxBody = 8 << 20

var errUnavailable = errors.New("preview unavailable")

type authority interface {
	ConsumePreviewTicket(context.Context, string, string) (machines.PreviewSession, error)
	AttachPreviewAdmitted(context.Context, string, string, machines.PreviewAdmit) (machines.PreviewAttachment, error)
	CheckPreviewAttachment(context.Context, string, string, string) (machines.PreviewAttachment, error)
	RenewPreviewAttachment(context.Context, string, string, string) (machines.PreviewAttachment, error)
	AuthorizePreviewRequest(context.Context, string, string, guestpreview.Request) (executiongrant.Grant, error)
	ReleasePreviewAttachment(context.Context, string, string, string) error
	DiscardPreviewAttachment(context.Context, string, string, string) error
}
type Gateway struct {
	ctx    context.Context
	policy previeworigin.Policy
	store  authority
	broker *previewrelay.Broker
	// slots bounds proxied preview streams globally, per user and per project
	// (newSlots). It is taken only after AttachPreviewAdmitted authenticated
	// the preview session, and before the attachment row exists (SEC-10).
	slots *streamlimit.Pool
	// limits charges every request before any authority or relay work
	// (limits.go). Nil only in unit-test literals.
	limits     *limiter
	handshakes *handshakeLimits
}

// PreviewStreamCapacity is the gateway's global proxied-stream bound.
const PreviewStreamCapacity = 32

// newSlots is the proxied-stream pool. Every proxied stream also holds one of
// the control plane's previewrelay.DataCapacity node data connections, so the
// project (and user) ceiling is also bounded by the project share of that
// smaller pool: with the default shares one project holds at most 8 of the 16
// data connections instead of all of them.
func newSlots(shares streamlimit.Shares) *streamlimit.Pool {
	return streamlimit.NewWithin(PreviewStreamCapacity, previewrelay.DataCapacity, shares)
}

func New(ctx context.Context, p previeworigin.Policy, s *machines.Store, b *previewrelay.Broker, shares streamlimit.Shares, limits config.PreviewLimits) (*Gateway, error) {
	if s == nil {
		return nil, errUnavailable
	}
	return newGateway(ctx, p, s, b, shares, limits)
}

// NewCustomer binds one gateway to a reviewed customer assignment.
// A different dashboard or preview origin cannot use its authority.
func NewCustomer(ctx context.Context, p previeworigin.Policy, s *machines.CustomerPreview, b *previewrelay.Broker, shares streamlimit.Shares, limits config.PreviewLimits) (*Gateway, error) {
	if ctx == nil || ctx.Err() != nil || s == nil || !s.MatchesPolicy(p) {
		return nil, errUnavailable
	}
	g, err := newGateway(ctx, p, s, b, shares, limits)
	if err != nil {
		return nil, err
	}
	g.handshakes = newHandshakeLimits(limits)
	return g, nil
}

func newGateway(ctx context.Context, p previeworigin.Policy, s authority, b *previewrelay.Broker, shares streamlimit.Shares, limits config.PreviewLimits) (*Gateway, error) {
	if ctx == nil || p.BaseOrigin() == "" || b == nil || shares.Validate() != nil {
		return nil, errUnavailable
	}
	l, err := newLimiter(limits)
	if err != nil {
		return nil, err
	}
	return &Gateway{ctx: ctx, policy: p, store: s, broker: b, slots: newSlots(shares), limits: l}, nil
}

// busyError is a typed pool refusal, answered with 429 and the refusing scope.
type busyError struct{ scope streamlimit.Scope }

func (e busyError) Error() string { return "preview capacity: " + string(e.scope) }

// hsts is host-only (no includeSubDomains, no preload): it pins HTTPS for the
// one route host and says nothing about the preview base or its siblings.
// Whether to preload the base is an operator decision (SEC-08,
// docs/runbooks/preview-domain.md).
const hsts = "max-age=31536000"

// securityHeaders are the gateway's own answer headers. Every answer carries
// exactly one value of each, and it is the gateway's: no guest value
// survives, so a guest can neither widen nor remove them, and a doubled
// Cross-Origin-Opener-Policy (which does not parse) cannot occur (BRW-82).
var securityHeaders = [...][2]string{
	{"Strict-Transport-Security", hsts},
	{"Cache-Control", "no-store"},
	{"Referrer-Policy", "no-referrer"},
	{"X-Content-Type-Options", "nosniff"},
	{"Cross-Origin-Opener-Policy", "same-origin"},
}

func security(w http.ResponseWriter) { securityHeader(w.Header()) }

// ErrServerName refuses a TLS handshake whose server name is not a route host.
var ErrServerName = errors.New("preview TLS server name is not a route host")

// TLSConfig is the preview listener's TLS configuration. The certificate is
// offered only to a ClientHello whose server name is exactly one route host
// of the policy: a missing server name, an IP address, the bare preview base,
// the dashboard host or any other name fails the handshake before any HTTP
// request exists (SEC-08). A resumed TLS 1.3 handshake skips certificate
// selection, so VerifyConnection checks the server name again for every
// handshake, resumed or not. ServeHTTP checks the same binding again. Each
// handshake takes the pair certs serves at that moment, so a reload reaches
// new connections without a restart (SEC-74).
func TLSConfig(p previeworigin.Policy, certs *Certificates) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !p.IsRouteHost(hello.ServerName) {
			return nil, ErrServerName
		}
		if cert := certs.Current(); cert != nil {
			return cert, nil
		}
		return nil, errNoCertificate
	}, VerifyConnection: func(state tls.ConnectionState) error {
		if !p.IsRouteHost(state.ServerName) {
			return ErrServerName
		}
		return nil
	}}
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	security(w)
	host, err := g.policy.RequestHost(r.Host)
	if err != nil || r.TLS == nil || r.URL.IsAbs() || r.RequestURI == "*" {
		http.Error(w, "invalid preview host", 421)
		return
	}
	origin, _ := g.policy.OriginForHost(host)
	// The TLS server name must be present and name exactly this route host.
	// 421 (Misdirected Request) is also what a browser needs when it reuses
	// an HTTP/2 connection for another route host covered by the wildcard
	// certificate: it retries on a fresh connection with the right SNI.
	if r.TLS.ServerName != host {
		http.Error(w, "invalid preview host", 421)
		return
	}
	// Request limits run before any authority lookup, slot or relay work.
	adm, admitted := g.admit(w, r, r.URL.Path == BootstrapPath)
	if !admitted {
		return
	}
	// No slot is taken before authentication: forged cookies and bootstrap
	// tickets cost one bounded database lookup each and never occupy the pool.
	if r.URL.Path == BootstrapPath {
		g.bootstrap(w, r, host)
		return
	}
	dest := r.Header.Values("Sec-Fetch-Dest")
	if len(dest) > 1 || (len(dest) == 1 && dest[0] == "serviceworker") || len(r.Header.Values("Service-Worker")) != 0 {
		http.Error(w, "preview service workers disabled", 403)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/_agents/") || r.Method == "CONNECT" || r.Method == "TRACE" {
		http.Error(w, "invalid preview request", 405)
		return
	}
	// Origin and Sec-Fetch-Site each carry one value. A present empty
	// field or conflicting duplicates cannot establish a trusted origin.
	origins, sites := r.Header.Values("Origin"), r.Header.Values("Sec-Fetch-Site")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != origin) ||
		len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") ||
		(len(sites) == 0 && len(origins) == 0) {
		http.Error(w, "preview origin refused", 403)
		return
	}
	upgrade := r.Header.Get("Upgrade") != ""
	if upgrade && (r.Method != "GET" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Origin") != origin) {
		http.Error(w, "preview upgrade refused", 403)
		return
	}
	total := len(r.RequestURI) + len(r.Host)
	for k, v := range r.Header {
		total += len(k)
		for _, s := range v {
			total += len(s)
		}
	}
	if total > 16<<10 || r.ContentLength > maxBody {
		http.Error(w, "preview request too large", 413)
		return
	}
	cookies := r.CookiesNamed(CookieName)
	if len(cookies) != 1 {
		http.Error(w, "preview authorization required", 401)
		return
	}
	token := cookies[0].Value
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(g.ctx, cancel)
	defer stop()
	stream, finish, err := g.attach(ctx, cancel, adm, token, host)
	var limited rateLimitedError
	if errors.As(err, &limited) {
		rateLimited(w, limited.scope, limited.wait)
		return
	}
	var busy busyError
	if errors.As(err, &busy) {
		w.Header().Set("Retry-After", "2")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprintf(w, `{"error":"preview_capacity","scope":%q}`+"\n", busy.scope)
		return
	}
	if errors.Is(err, noderelay.ErrAnswerTimeout) {
		// The node's relay is live but did not answer this open in time
		// (busy with earlier requests); only this request failed.
		noderelay.WriteTimeout(w)
		return
	}
	if err != nil {
		http.Error(w, "preview unavailable", 409)
		return
	}
	defer finish()
	r = r.Clone(ctx)
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	var dialMu sync.Mutex
	used := false
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10, ResponseHeaderTimeout: 10 * time.Second, DialContext: func(context.Context, string, string) (net.Conn, error) {
		dialMu.Lock()
		defer dialMu.Unlock()
		if used {
			return nil, errUnavailable
		}
		used = true
		return stream, nil
	}}
	defer transport.CloseIdleConnections()
	proxy := httputil.ReverseProxy{Transport: transport, FlushInterval: -1, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.Out.URL.Scheme = "http"
		pr.Out.URL.Host = "guest.invalid"
		pr.Out.Host = r.Host
		stripRequest(pr.Out.Header)
		pr.Out.Header.Set("X-Forwarded-Proto", "https")
	}, ModifyResponse: func(response *http.Response) error {
		if err := sanitizeResponse(response); err != nil {
			return err
		}
		// Set replaces every guest value of these names.
		securityHeader(response.Header)
		// A trailer the guest announces is announced to the browser, and
		// net/http then sends the header map's value of that name, the
		// gateway's own, a second time as a trailer.
		dropSecurityHeaders(response.Trailer)
		if response.StatusCode != http.StatusSwitchingProtocols {
			// An upgrade's body is the connection itself and has no trailers.
			response.Body = scrubTrailers{response.Body, response}
		}
		return nil
	}, ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
		security(w)
		http.Error(w, "preview upstream unavailable", 502)
	}}
	// ReverseProxy adds the answer's headers to the writer's, so the copy set
	// above would go out beside the one ModifyResponse sets on the answer
	// (BRW-82). From here on, ModifyResponse (every proxied answer, 101
	// included) and ErrorHandler (every proxy failure) set the only copy.
	dropSecurityHeaders(w.Header())
	proxy.ServeHTTP(noInformational{w}, r)
}

// scrubTrailers drops guest trailer fields named like a security header that
// the guest did not announce. The transport fills Response.Trailer only once
// the body has been read to its end, and ReverseProxy forwards the trailers
// after closing the body, so Close is the last point before they reach the
// writer.
type scrubTrailers struct {
	io.ReadCloser
	response *http.Response
}

func (s scrubTrailers) Close() error {
	err := s.ReadCloser.Close()
	dropSecurityHeaders(s.response.Trailer)
	return err
}

// noInformational drops the guest's informational (1xx) answers, such as 103
// Early Hints. httputil.ReverseProxy copies a 1xx answer's headers to the
// client before ModifyResponse runs, so a forwarded 1xx would carry a guest
// Set-Cookie, Clear-Site-Data or Alt-Svc past sanitizeResponse. The headers
// the proxy copied for the dropped answer are cleared, so none of them can
// reach the final response either. 101 is not an informational answer here:
// the proxy hands an upgrade over after ModifyResponse.
type noInformational struct{ http.ResponseWriter }

func (w noInformational) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		clear(w.ResponseWriter.Header())
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach Flush and Hijack.
func (w noInformational) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func securityHeader(h http.Header) {
	for _, kv := range securityHeaders {
		h.Set(kv[0], kv[1])
	}
}
func dropSecurityHeaders(h http.Header) {
	for _, kv := range securityHeaders {
		h.Del(kv[0])
	}
}
func stripRequest(h http.Header) {
	for k := range h {
		lower := strings.ToLower(k)
		if lower == "authorization" || lower == "proxy-authorization" || lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-agents-") || strings.HasPrefix(lower, "x-shapebox-") {
			h.Del(k)
		}
	}
	req := &http.Request{Header: h}
	cookies := req.Cookies()
	h.Del("Cookie")
	for _, c := range cookies {
		if !platformCookie(c.Name) {
			req.AddCookie(c)
		}
	}
}

// platformCookies are the cookie name prefixes the gateway reserves, matched
// in any case: a guest can neither set a cookie so named nor receive one.
// They cover the platform's cookies (__Host-shapebox, __Host-shapebox-oidc,
// __Host-shapebox-preview, shapebox-dev) and, still reserved after the
// rename (R6), the pre-rename prefixes, so a browser that kept a cookie of
// an earlier install never hands it to a guest.
var platformCookies = [...]string{"__host-shapebox", "shapebox", "__host-agents-", "agents-cloud"}

func platformCookie(name string) bool {
	lower := strings.ToLower(name)
	for _, p := range platformCookies {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}
func sanitizeResponse(r *http.Response) error {
	for _, raw := range r.Header.Values("Set-Cookie") {
		c, e := http.ParseSetCookie(raw)
		if e != nil || c.Domain != "" || setCookieDomain(raw) || platformCookie(c.Name) {
			return errUnavailable
		}
	}
	for _, key := range []string{"Clear-Site-Data", "Service-Worker-Allowed", "Alt-Svc", "Proxy-Authenticate", "WWW-Authenticate"} {
		r.Header.Del(key)
	}
	return nil
}

// setCookieDomain reports whether a browser would read a Domain attribute
// in a Set-Cookie value. Browsers trim whitespace around attribute names and
// values (RFC 6265 section 5.2); http.ParseSetCookie does not, and files
// "domain = x" as an unparsed attribute, so its Domain stays empty
// (SEC-77, found by FuzzSanitizeResponse).
func setCookieDomain(raw string) bool {
	attributes := strings.Split(raw, ";")
	for _, attribute := range attributes[1:] {
		name, value, _ := strings.Cut(attribute, "=")
		if strings.EqualFold(strings.TrimSpace(name), "domain") && strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}
func (g *Gateway) bootstrap(w http.ResponseWriter, r *http.Request, host string) {
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || (len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != g.policy.DashboardOrigin()) || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		http.Error(w, "invalid preview bootstrap", 403)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if r.ParseForm() != nil || len(r.PostForm) != 1 || len(r.PostForm["token"]) != 1 {
		http.Error(w, "invalid preview bootstrap", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(g.ctx, cancel)
	defer stop()
	// AfterFunc is asynchronous even when shutdown has already started.
	// Refuse before consuming a one-use ticket and withhold late replies.
	if g.ctx.Err() != nil || ctx.Err() != nil {
		http.Error(w, "preview bootstrap refused", 403)
		return
	}
	session, e := g.store.ConsumePreviewTicket(ctx, r.PostForm.Get("token"), host)
	if e != nil || g.ctx.Err() != nil || ctx.Err() != nil || session.ExpectedHost != host || !session.ExpiresAt.After(time.Now()) {
		http.Error(w, "preview bootstrap refused", 403)
		return
	}
	var random [16]byte
	if _, e := rand.Read(random[:]); e != nil {
		http.Error(w, "preview unavailable", 503)
		return
	}
	nonce := base64.RawStdEncoding.EncodeToString(random[:])
	// The new session's first request is recognized (limits.go).
	g.learnSession(session.Token, session.UserID, session.ExpiresAt)
	// Learning can wait on the limiter lock. Drop the hint if shutdown
	// or expiry overtook the response while we waited.
	if g.ctx.Err() != nil || ctx.Err() != nil || !session.ExpiresAt.After(time.Now()) {
		g.forgetSession(session.Token)
		http.Error(w, "preview bootstrap refused", 403)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: session.Token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: session.ExpiresAt})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	fmt.Fprintf(w, `<!doctype html><meta name="referrer" content="no-referrer"><title>Opening private preview</title><a href="/">Open preview</a><script nonce="%s">location.replace('/')</script>`, nonce)
}
