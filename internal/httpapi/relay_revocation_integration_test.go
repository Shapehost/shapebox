//go:build integration

package httpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
)

// Exercise the actual control endpoints, including TLS client authentication,
// identity revalidation and slot release. No guest or data channel is involved.
func TestDesktopPreviewRelayRevocationMTLS(t *testing.T) {
	db, parent := httpDatabase(t)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	svc := auth.NewService(db)
	bootstrap, err := auth.GenerateToken()
	must(err)
	must(svc.IssueBootstrap(ctx, bootstrap, time.Minute))
	admin, err := svc.RedeemBootstrap(ctx, bootstrap, "relay@example.test", "local relay test password", "Relay")
	must(err)
	ca, key, err := nodepki.GenerateCA()
	must(err)
	issuer, err := nodepki.LoadIssuer(ca, key)
	must(err)
	nodes := enrollment.NewStore(db, issuer)
	ticket, err := nodes.Issue(ctx, admin.User.ID, "lab", "relay-issuance", time.Minute)
	must(err)
	oldKey, csr, err := nodepki.GenerateAgentCSR()
	must(err)
	original, err := nodes.Redeem(ctx, ticket.Token, csr)
	must(err)
	old, err := tls.X509KeyPair(original.CertificatePEM, oldKey)
	must(err)

	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	const host = "control.test"
	cfg := config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: "https://" + host, DatabaseURLFile: "/unused", TLSCertFile: "/unused", TLSKeyFile: "/unused"}
	api, err := NewWithMachines(svc, cfg, nodes, machines.NewStore(db))
	must(err)
	desktop, preview := desktoprelay.New(ctx), previewrelay.New(ctx)
	policy, err := previeworigin.New(cfg.ExternalOrigin, "https://preview.test")
	must(err)
	must(EnableDesktopRelay(api, desktop, ctx))
	must(EnablePreviewRelay(api, preview, ctx, &policy))
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("missing node CA")
	}
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.Config.Handler = api
	server.StartTLS()
	h := api.(*Handler)
	routes := []struct {
		path, protocol string
		live           func(string) (bool, int)
		slots          chan struct{}
	}{
		{"/v1/nodes/desktop-relay", desktoprelay.ControlProtocol, desktop.Live, h.desktopControlSlots},
		{"/v1/nodes/preview-relay", previewrelay.ControlProtocol, preview.Live, h.previewControlSlots},
	}
	dial := func(cert tls.Certificate, refused bool) []*websocket.Conn {
		t.Helper()
		// Keep the httptest server pin and dial loopback, overriding only the
		// HTTP Host header for the configured dashboard and preview policy.
		tr := server.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
		tr.TLSClientConfig.MinVersion = tls.VersionTLS13
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		var opened []*websocket.Conn
		for _, r := range routes {
			c, res, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(server.URL, "https")+r.path, &websocket.DialOptions{HTTPClient: client, Host: host, Subprotocols: []string{r.protocol}})
			if c != nil {
				t.Cleanup(func() { c.CloseNow() })
			}
			if refused {
				if err == nil || c != nil || res == nil || res.StatusCode != http.StatusUnauthorized {
					t.Fatalf("%s expected HTTP 401: %v", r.path, err)
				}
				continue
			}
			must(err)
			if c.Subprotocol() != r.protocol {
				t.Fatal("wrong protocol", r.path)
			}
			opened = append(opened, c)
		}
		return opened
	}
	wait := func(what string, active bool, draining, slots int) {
		t.Helper()
		relayWait(t, 10*time.Second, what, func() bool {
			for _, r := range routes {
				live, d := r.live(original.NodeID)
				if live != active || d != draining || len(r.slots) != slots {
					return false
				}
			}
			return true
		})
	}
	// These control sockets carry no application messages during the test.
	// Keep readers active for ping responses and observe remote closure.
	ping := func(conns []*websocket.Conn) {
		t.Helper()
		check, end := context.WithTimeout(ctx, 2*time.Second)
		defer end()
		for _, c := range conns {
			c.CloseRead(ctx)
			must(c.Ping(check))
		}
	}
	disconnected := func(conns []*websocket.Conn) {
		t.Helper()
		check, end := context.WithTimeout(ctx, 2*time.Second)
		defer end()
		for i, c := range conns {
			select {
			case <-c.CloseRead(ctx).Done():
				must(ctx.Err())
			case <-check.Done():
				t.Fatalf("%s expected server disconnect", routes[i].path)
			}
		}
	}

	initial := dial(old, false)
	wait("original relays", true, 0, 1)
	newKey, nextCSR, err := nodepki.GenerateAgentCSR()
	must(err)
	replacement, err := nodes.Rotate(ctx, old.Leaf, "relay-rotation", nextCSR)
	must(err)
	next, err := tls.X509KeyPair(replacement.CertificatePEM, newKey)
	must(err)
	current := dial(next, false)
	wait("rotation overlap", true, 1, 2)
	ping(initial)
	ping(current)
	// Brokers revalidate every five seconds. The usual three-minute drain
	// cannot explain retirement within this observation window.
	start := time.Now()
	must(nodes.AcknowledgeRotation(ctx, next.Leaf, "relay-rotation"))
	wait("retired relays released", true, 0, 1)
	disconnected(initial)
	t.Logf("retirement call start through both disconnect observations: %s", time.Since(start))
	dial(old, true)
	wait("successors remain live", true, 0, 1)
	ping(current)
	start = time.Now()
	must(nodes.Revoke(ctx, admin.User.ID, original.NodeID))
	wait("revoked relays released", false, 0, 0)
	disconnected(current)
	t.Logf("revocation call start through both disconnect observations: %s", time.Since(start))
	dial(next, true)
	wait("redial refused", false, 0, 0)
}
