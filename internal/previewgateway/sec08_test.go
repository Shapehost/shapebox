package previewgateway

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func wantMisdirected(t *testing.T, w *httptest.ResponseRecorder, what string) {
	t.Helper()
	if w.Code != http.StatusMisdirectedRequest || w.Body.String() != "invalid preview host\n" {
		t.Fatalf("%s: want fixed 421, got %d %q", what, w.Code, w.Body.String())
	}
}

// SEC-08: the TLS server name must be present and name exactly the requested
// route host. A missing, foreign or other-route server name is refused with
// the fixed 421 before any request limit, ticket lookup or attachment.
func TestSEC08ServerNameMustNameTheRouteHost(t *testing.T) {
	g, f, host, _ := testLimited(t)
	other, _ := g.policy.RouteHost(strings.Repeat("c", 32), strings.Repeat("d", 32), "key")
	for _, sni := range []string{"", other, "preview.test", "control.test", strings.ToUpper(host), "x." + host} {
		for _, bootstrap := range []bool{false, true} {
			r := previewRequest(host, "192.0.2.7:1", "secret-cookie")
			if bootstrap {
				r = bootstrapRequest(host, "192.0.2.7:1", "secret-ticket")
			}
			r.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: sni}
			wantMisdirected(t, serveGateway(g, r), "sni "+sni)
		}
	}
	if attached, consumed, _ := f.counts(); attached != 0 || consumed != 0 {
		t.Fatal("misdirected requests reached the authority", attached, consumed)
	}
	// Refusals were not charged: the address's small burst is still intact,
	// and the matching server name is served.
	if w := serveGateway(g, bootstrapRequest(host, "192.0.2.7:1", "secret-ticket")); w.Code != 200 {
		t.Fatal("matching server name refused", w.Code)
	}
	if w := serveGateway(g, previewRequest(host, "192.0.2.7:1", "secret-cookie")); w.Code == 421 {
		t.Fatal("matching server name misdirected")
	}
	if attached, consumed, _ := f.counts(); attached != 1 || consumed != 1 {
		t.Fatal("matching requests did not reach the authority", attached, consumed)
	}
}

// SEC-08: a host that is not exactly one route host gets the same fixed 421,
// with no limiter charge, authority call or node contact. There is no
// default backend.
func TestSEC08UnknownHostsGetFixedRefusalWithoutBackend(t *testing.T) {
	g, f, host, _ := testLimited(t)
	label := strings.TrimSuffix(host, ".preview.test")
	for _, h := range []string{"", "preview.test", "control.test", "x." + host, host + ".", strings.ToUpper(host), host + ":443", host + ":8443", label[1:] + ".preview.test", label + ".evil.test", "127.0.0.1", "[::1]", "guest.invalid"} {
		for _, bootstrap := range []bool{false, true} {
			r := previewRequest(host, "192.0.2.8:1", "secret-cookie")
			if bootstrap {
				r = bootstrapRequest(host, "192.0.2.8:1", "secret-ticket")
			}
			r.Host = h
			r.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: strings.Split(h, ":")[0]}
			wantMisdirected(t, serveGateway(g, r), "host "+h)
		}
	}
	plain := previewRequest(host, "192.0.2.8:1", "secret-cookie")
	plain.TLS = nil
	wantMisdirected(t, serveGateway(g, plain), "plaintext")
	absolute := previewRequest(host, "192.0.2.8:1", "secret-cookie")
	absolute.RequestURI = "https://" + host + "/"
	absolute.URL.Scheme, absolute.URL.Host = "https", host
	wantMisdirected(t, serveGateway(g, absolute), "absolute-form")
	if attached, consumed, _ := f.counts(); attached != 0 || consumed != 0 || f.authorized != 0 {
		t.Fatal("unknown hosts reached the authority", attached, consumed, f.authorized)
	}
	if in, _, _ := g.slots.InUse(); in != 0 {
		t.Fatal("slots held", in)
	}
	if w := serveGateway(g, bootstrapRequest(host, "192.0.2.8:1", "secret-ticket")); w.Code != 200 {
		t.Fatal("refusals were charged to the address", w.Code)
	}
}

func testLimited(t *testing.T) (*Gateway, *fakeAuthority, string, *testClock) {
	t.Helper()
	return limitedGateway(t, smallPreviewLimits())
}

func previewCertificate(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func handshake(t *testing.T, server *tls.Config, client *tls.Config) (serverErr, clientErr error) {
	t.Helper()
	sc, cc := net.Pipe()
	defer sc.Close()
	defer cc.Close()
	deadline := time.Now().Add(10 * time.Second)
	sc.SetDeadline(deadline)
	cc.SetDeadline(deadline)
	done := make(chan error, 1)
	go func() {
		s := tls.Server(sc, server)
		e := s.Handshake()
		if e != nil {
			sc.Close()
		}
		done <- e
	}()
	c := tls.Client(cc, client)
	clientErr = c.Handshake()
	if clientErr != nil {
		cc.Close()
	}
	return <-done, clientErr
}

// SEC-08: the listener's TLS configuration offers the certificate only to a
// ClientHello naming one route host; everything else fails the handshake.
func TestSEC08TLSConfigRefusesNonRouteServerNames(t *testing.T) {
	p, e := previeworigin.New("https://control.test", "https://preview.test")
	if e != nil {
		t.Fatal(e)
	}
	host, _ := p.RouteHost(strings.Repeat("a", 32), strings.Repeat("b", 32), "key")
	cert := previewCertificate(t, "*.preview.test")
	config := TLSConfig(p, StaticCertificate(cert))
	if config.MinVersion != tls.VersionTLS13 || len(config.Certificates) != 0 || config.GetCertificate == nil || config.VerifyConnection == nil {
		t.Fatal("unexpected preview TLS configuration")
	}
	serverErr, clientErr := handshake(t, config, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if serverErr != nil || clientErr != nil {
		t.Fatal("route host handshake failed", serverErr, clientErr)
	}
	for _, name := range []string{"", "127.0.0.1", "preview.test", "control.test", "x." + host, strings.Repeat("f", 31) + ".preview.test", "guest.invalid"} {
		// The certificate itself is never sent: certificate selection
		// refuses, not only the later connection check.
		presented := false
		serverErr, clientErr := handshake(t, config, &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
			presented = true
			return nil
		}})
		if clientErr == nil || !errors.Is(serverErr, ErrServerName) || presented {
			t.Fatalf("server name %q: server %v client %v presented %v", name, serverErr, clientErr, presented)
		}
	}
	if serverErr, clientErr := handshake(t, config, &tls.Config{ServerName: host, InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}); serverErr == nil || clientErr == nil {
		t.Fatal("TLS 1.2 accepted")
	}
}

// SEC-08: every gateway answer pins HTTPS for the route host only, and a
// guest cannot widen it to the preview base or its siblings.
func TestSEC08HostOnlyHSTS(t *testing.T) {
	g, _, host, _ := testLimited(t)
	r := previewRequest(host, "192.0.2.9:1", "")
	r.Host = "preview.test"
	if w := serveGateway(g, r); w.Header().Get("Strict-Transport-Security") != "max-age=31536000" {
		t.Fatal("refusal without host-only HSTS", w.Header())
	}
	h := http.Header{"Strict-Transport-Security": {"max-age=63072000; includeSubDomains; preload"}}
	securityHeader(h)
	if got := h.Values("Strict-Transport-Security"); len(got) != 1 || got[0] != "max-age=31536000" {
		t.Fatal("guest HSTS kept", got)
	}
}

// SEC-08: the guest cannot set a cookie that reaches another route host or
// shadows the gateway's, whatever the case of the name or attribute, and the
// gateway's cookies never reach the guest.
func TestSEC08GuestCookiesStayHostOnly(t *testing.T) {
	g, _, host, _ := testLimited(t)
	for _, cookie := range []string{"app=x; domain=preview.test", "app=x; Domain=.preview.test", "app=x; Domain=" + host, "__HOST-agents-cloud-preview=x; Secure; Path=/", "Agents-Cloud-Session=x; Secure", "__host-agents-other=x; Secure; Path=/", "app=x;  domain = .preview.test", "app=x; Domain =preview.test", "app=x;\tDOMAIN\t=\tpreview.test"} {
		if sanitizeResponse(&http.Response{Header: http.Header{"Set-Cookie": {"ok=1; Secure", cookie}}}) == nil {
			t.Fatal("accepted", cookie)
		}
	}
	// SEC-77: a browser splits the attributes at ';', trims SP and HTAB around
	// each name and value and matches the name case-insensitively (RFC 6265
	// section 5.2); the last Domain wins and a leading dot is dropped. Any
	// non-empty Domain in any attribute position is refused, quoted or not.
	for _, cookie := range []string{
		"app=x; dOmAiN=preview.test",
		"app=x;Domain=preview.test",
		"app=x; Domain=preview.test;",
		"app=x; Domain=; Domain=preview.test",
		"app=x; Domain=preview.test; Domain=",
		"app=x; Domain=preview.test; Domain=" + host,
		`app=x; Domain="preview.test"`,
		"app=x; Domain=..preview.test",
		"app=x; junk; a=b=c; ;; Domain =preview.test",
		"app=x; Secure; HttpOnly; SameSite=None; \tDomain\t= preview.test \t",
		"app=x; Domain=pr\u00e9view.test",
		"app=x; Domain=preview.test\u00a0",
		"app=x; Domain==preview.test",
		" __Host-Agents-Cloud-Preview =x; Secure; Path=/",
		"AGENTS-CLOUD=x",
		"=x",
		"noequals",
		"",
	} {
		if sanitizeResponse(&http.Response{Header: http.Header{"Set-Cookie": {"ok=1; Secure", cookie}}}) == nil {
			t.Fatalf("accepted %q", cookie)
		}
	}
	// A folded header line arrives joined; it is refused like any other.
	folded, e := http.ReadResponse(bufio.NewReader(strings.NewReader("HTTP/1.1 200 OK\r\nSet-Cookie: ok=1\r\nSet-Cookie: app=x;\r\n Domain=preview.test\r\nContent-Length: 0\r\n\r\n")), nil)
	if e == nil && sanitizeResponse(folded) == nil {
		t.Fatal("accepted a folded Domain attribute", folded.Header.Values("Set-Cookie"))
	}
	// Host-only cookies stay usable: a missing or empty Domain is ignored by
	// browsers, and the guest may use its own __Host- and __Secure- names.
	for _, cookie := range []string{
		"app=x",
		"app=x; Domain=",
		"app=x; Domain",
		"app=x; Domain= \t",
		"app=x; Path=/a; Secure; HttpOnly; SameSite=Lax; Max-Age=60",
		"__Host-app=x; Secure; Path=/",
		"__Secure-app=x; Secure",
		"app=x; mydomain=preview.test",
	} {
		if e := sanitizeResponse(&http.Response{Header: http.Header{"Set-Cookie": {"ok=1; Secure", cookie}}}); e != nil {
			t.Fatalf("refused host-only %q: %v", cookie, e)
		}
	}
	h := http.Header{"Cookie": {"__HOST-AGENTS-CLOUD-PREVIEW=a; AGENTS-CLOUD-x=b; app=c"}}
	stripRequest(h)
	if h.Get("Cookie") != "app=c" {
		t.Fatal("gateway cookie forwarded", h.Get("Cookie"))
	}
	w := serveGateway(g, bootstrapRequest(host, "192.0.2.10:1", "secret-ticket"))
	cookies := w.Result().Cookies()
	if w.Code != 200 || len(cookies) != 1 || !strings.HasPrefix(cookies[0].Name, "__Host-") || cookies[0].Domain != "" || cookies[0].Path != "/" || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode || strings.Contains(strings.ToLower(w.Header().Get("Set-Cookie")), "domain=") {
		t.Fatal("bootstrap cookie not host-only", w.Code, w.Header().Get("Set-Cookie"))
	}
}

// anySessionCache offers the last stored session for every server name, as a
// hostile client may.
type anySessionCache struct{ last *tls.ClientSessionState }

func (c *anySessionCache) Get(string) (*tls.ClientSessionState, bool) { return c.last, c.last != nil }
func (c *anySessionCache) Put(_ string, s *tls.ClientSessionState) {
	if s != nil {
		c.last = s
	}
}

// resume runs a handshake and one byte of application data each way, so the
// client receives the server's session tickets.
func resume(t *testing.T, server *tls.Config, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	// A buffered loopback connection: a TLS 1.3 server sends its tickets
	// before it reads the client's Finished, which deadlocks on net.Pipe.
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	cc, e := net.Dial("tcp", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer cc.Close()
	sc, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer sc.Close()
	deadline := time.Now().Add(10 * time.Second)
	sc.SetDeadline(deadline)
	cc.SetDeadline(deadline)
	go func() {
		s := tls.Server(sc, server)
		if s.Handshake() != nil {
			sc.Close()
			return
		}
		s.Write([]byte{1})
	}()
	c := tls.Client(cc, client)
	if e := c.Handshake(); e != nil {
		return tls.ConnectionState{}, e
	}
	var b [1]byte
	if _, e := c.Read(b[:]); e != nil {
		return tls.ConnectionState{}, e
	}
	return c.ConnectionState(), nil
}

// SEC-08: a TLS 1.3 resumption skips certificate selection, so the server
// name is checked again for resumed handshakes. A session established for a
// route host cannot be resumed without a server name or with a non-route one.
func TestSEC08ResumedHandshakeStillNeedsRouteServerName(t *testing.T) {
	p, e := previeworigin.New("https://control.test", "https://preview.test")
	if e != nil {
		t.Fatal(e)
	}
	host, _ := p.RouteHost(strings.Repeat("a", 32), strings.Repeat("b", 32), "key")
	other, _ := p.RouteHost(strings.Repeat("c", 32), strings.Repeat("d", 32), "key")
	config := TLSConfig(p, StaticCertificate(previewCertificate(t, "*.preview.test")))
	for _, name := range []string{"", "127.0.0.1", "preview.test", "control.test", "x." + host} {
		cache := &anySessionCache{}
		client := func(sni string) *tls.Config {
			return &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, ClientSessionCache: cache}
		}
		if _, e := resume(t, config, client(host)); e != nil || cache.last == nil {
			t.Fatal("route host handshake failed or issued no ticket", e)
		}
		// The control case: the ticket resumes for another route host.
		if state, e := resume(t, config, client(other)); e != nil || !state.DidResume {
			t.Fatal("route host resumption did not resume", e, state.DidResume)
		}
		if state, e := resume(t, config, client(name)); e == nil {
			t.Fatalf("server name %q resumed a route host session (resumed %v)", name, state.DidResume)
		}
	}
}
