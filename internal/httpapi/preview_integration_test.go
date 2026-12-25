//go:build integration

package httpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previewgateway"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
)

func TestPreviewHTTPOriginSessionCSRFAndNodeBoundary(t *testing.T) {
	f := newEventFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.handler.previewBroker = previewrelay.New(ctx)
	f.handler.previewContext = ctx
	f.handler.previewManagementSlots = streamlimit.New(previewManagementCapacity, streamlimit.DefaultShares())
	policy, _ := previeworigin.New("https://console.control.test", "https://apps.preview.test")
	f.handler.previewPolicy = &policy
	f.handler.machines = machines.NewStore(f.db)
	path := "/v1/projects/" + f.project + "/machines/" + strings.Repeat("a", 32) + "/previews"
	for _, tc := range []struct {
		origin, cookie, csrf string
		want                 int
	}{{"", f.token, auth.CSRF(f.token), 403}, {"https://other.example", f.token, auth.CSRF(f.token), 403}, {f.server.URL, "", auth.CSRF(f.token), 401}, {f.server.URL, f.token, "", 403}} {
		r, _ := http.NewRequest("POST", f.server.URL+path, strings.NewReader(`{"key":"x","port":8080}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("X-CSRF-Token", tc.csrf)
		r.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: tc.cookie})
		resp, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatal(resp.StatusCode, tc.want)
		}
	}
	terminalPOST(t, f, path, f.token, `{"key":"x","port":8080,"agent_epoch":"forged"}`, 400, nil)
	for _, suffix := range []string{"preview-relay", "preview-data"} {
		r, _ := http.NewRequest("GET", f.server.URL+"/v1/nodes/"+suffix, nil)
		protocol := previewrelay.ControlProtocol
		if suffix == "preview-data" {
			protocol = previewrelay.DataProtocol
		}
		r.Header.Set("Sec-WebSocket-Protocol", protocol)
		resp, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatal("node stream without mTLS", resp.StatusCode)
		}
	}
}
func TestPreviewDataUnpairedHandshakesHaveIndependentBound(t *testing.T) {
	f, _, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f.handler.previewBroker = previewrelay.New(ctx)
	f.handler.previewContext = ctx
	f.handler.previewDataSlots = make(chan struct{}, 16)
	f.handler.secure = true
	var der []byte
	if e := f.db.QueryRowContext(f.ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	// Inject verified transport metadata for this handler-bound regression only;
	// this does not count as actual TLS client-certificate qualification.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		f.handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	f.handler.host = strings.TrimPrefix(server.URL, "http://")
	var sockets []*websocket.Conn
	defer func() {
		for _, c := range sockets {
			c.CloseNow()
		}
	}()
	dial := func() (*websocket.Conn, *http.Response, error) {
		return websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/v1/nodes/preview-data", &websocket.DialOptions{Subprotocols: []string{previewrelay.DataProtocol}})
	}
	for i := 0; i < 16; i++ {
		c, _, e := dial()
		if e != nil {
			t.Fatal("bounded slot admission", i, e)
		}
		sockets = append(sockets, c)
	}
	c, response, e := dial()
	if c != nil {
		c.CloseNow()
	}
	if e == nil || response == nil || response.StatusCode != 429 {
		t.Fatal("unbounded authenticated handshake", e, response)
	}
	sockets[0].CloseNow()
	deadline := time.Now().Add(time.Second)
	for len(f.handler.previewDataSlots) != 15 {
		if time.Now().After(deadline) {
			t.Fatal("handshake slot not released")
		}
		time.Sleep(time.Millisecond)
	}
	c, _, e = dial()
	if e != nil {
		t.Fatal("released slot not reusable", e)
	}
	sockets = append(sockets, c)
	if e = previewrelay.WriteJSON(ctx, c, previewrelay.DataHello{Nonce: strings.Repeat("a", 64), AttachmentID: strings.Repeat("b", 32), RequestSHA256: strings.Repeat("c", 64)}); e != nil {
		t.Fatal(e)
	}
	deadline = time.Now().Add(time.Second)
	for len(f.handler.previewDataSlots) != 15 {
		if time.Now().After(deadline) {
			t.Fatal("rejected nonce retained slot")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPreviewControlAdmissionBoundBeforeIdentityDatabaseWait(t *testing.T) {
	f, _, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f.handler.previewBroker = previewrelay.New(ctx)
	f.handler.previewContext = ctx
	f.handler.previewControlSlots = make(chan struct{}, 64)
	f.handler.secure = true
	var der []byte
	if e := f.db.QueryRowContext(f.ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		f.handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	f.handler.host = strings.TrimPrefix(server.URL, "http://")
	lock, e := f.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Rollback()
	if _, e = lock.ExecContext(ctx, `SELECT id FROM nodes WHERE id='node-a' FOR UPDATE`); e != nil {
		t.Fatal(e)
	}
	request := func() (int, error) {
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/v1/nodes/preview-relay", nil)
		r.Header.Set("Sec-WebSocket-Protocol", previewrelay.ControlProtocol)
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			return 0, e
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		return response.StatusCode, nil
	}
	done := make(chan error, 64)
	for i := 0; i < 64; i++ {
		go func() { _, e := request(); done <- e }()
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(f.handler.previewControlSlots) != 64 {
		if time.Now().After(deadline) {
			t.Fatal("control requests not held before DB", len(f.handler.previewControlSlots))
		}
		time.Sleep(time.Millisecond)
	}
	status, e := request()
	if e != nil || status != 429 {
		t.Fatal("control admission unbounded", status, e)
	}
	if e = lock.Rollback(); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 64; i++ {
		select {
		case e := <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-ctx.Done():
			t.Fatal("control requests leaked")
		}
	}
	if len(f.handler.previewControlSlots) != 0 {
		t.Fatal("control slots leaked")
	}
}

func TestPreviewDataExactAcknowledgementAndCancellation(t *testing.T) {
	f, _, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	broker := previewrelay.New(ctx)
	f.handler.previewBroker = broker
	f.handler.previewContext = ctx
	f.handler.previewDataSlots = make(chan struct{}, 16)
	f.handler.secure = true
	var der []byte
	if e := f.db.QueryRowContext(ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	// Store-backed identity with simulated verified TLS metadata; actual mTLS is a runtime gate.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		f.handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	f.handler.host = strings.TrimPrefix(server.URL, "http://")
	attachment, hash := strings.Repeat("b", 32), strings.Repeat("c", 64)
	pairing, _, ok := broker.Reserve("node-a", "user", "project")
	if !ok {
		t.Fatal("pairing refused")
	}
	nonce, entry, cleanup, e := pairing.Prepare(ctx, "node-a", attachment, hash)
	if e != nil {
		t.Fatal(e)
	}
	defer cleanup()
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/v1/nodes/preview-data", &websocket.DialOptions{Subprotocols: []string{previewrelay.DataProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	hello := previewrelay.DataHello{Nonce: nonce, AttachmentID: attachment, RequestSHA256: hash}
	if e = previewrelay.WriteJSON(ctx, node, hello); e != nil {
		t.Fatal(e)
	}
	var ack previewrelay.DataAck
	if e = previewrelay.ReadJSON(ctx, node, &ack); e != nil || !ack.ValidFor(hello) {
		t.Fatal("exact ack", e)
	}
	var stream io.ReadWriteCloser
	select {
	case stream = <-entry.Ready:
	case <-ctx.Done():
		t.Fatal("notdelivered")
	}
	defer stream.Close()
	if e = node.Write(ctx, websocket.MessageBinary, []byte("owned")); e != nil {
		t.Fatal(e)
	}
	raw := make([]byte, 5)
	if _, e = io.ReadFull(stream, raw); e != nil || string(raw) != "owned" {
		t.Fatal("binaryhandoff", e)
	}
	if _, e = broker.Consume("node-a", hello); e == nil {
		t.Fatal("nonce reused")
	}
	cleanup()
	readCtx, end := context.WithTimeout(ctx, time.Second)
	defer end()
	if _, _, e = node.Read(readCtx); e == nil {
		t.Fatal("canceledpairlive")
	}
}

func TestPreviewManagementDiscoveryBootstrapAndRevoke(t *testing.T) {
	testPreviewManagement(t, false)
}

func TestCustomerPreviewManagement(t *testing.T) {
	testPreviewManagement(t, true)
}

func testPreviewManagement(t *testing.T, customer bool) {
	t.Helper()
	f, machine, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	broker := previewrelay.New(ctx)
	dashboard, baseOrigin := "https://console.control.test", "https://apps.preview.test:8443"
	var withdraw func()
	if customer {
		// Customer registration needs known ICANN suffixes on all three sites.
		dashboard, baseOrigin = "https://console.example.com", "https://apps.example.org:8443"
		p, err := f.service.Authenticate(ctx, f.token)
		if err != nil {
			t.Fatal(err)
		}
		f.handler.customerPreview, withdraw = machines.CustomerHTTPFixture(t, f.handler.machines, p, ctx, f.project, dashboard, "https://apps.example.net:8443", baseOrigin)
	}
	policy, e := previeworigin.New(dashboard, baseOrigin)
	if e != nil {
		t.Fatal(e)
	}
	f.handler.previewBroker = broker
	f.handler.previewContext = ctx
	f.handler.previewPolicy = &policy
	f.handler.previewManagementSlots = streamlimit.New(previewManagementCapacity, streamlimit.DefaultShares())
	var der []byte
	if e = f.db.QueryRowContext(ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	// Simulated node transport supplies a real enrolled certificate to the store;
	// this validates HTTP/store binding, not a real guest or mTLS handshake.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
		if e == nil {
			broker.ServeNode(r.Context(), "node-a", cert, c, func(context.Context) error { return nil })
		}
	}))
	defer server.Close()
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), &websocket.DialOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	done := make(chan struct{})
	unexpectedOpen := make(chan struct{})
	go func() {
		defer close(done)
		for {
			var q previewrelay.Request
			if previewrelay.ReadJSON(ctx, node, &q) != nil {
				return
			}
			_, hash, e := q.Binding()
			if e != nil || q.Discovery == nil {
				close(unexpectedOpen)
				return
			}
			result := guestpreview.DiscoveryResult{Version: 1, Discovery: *q.Discovery, RequestSHA256: hash, Epochs: guestpreview.Epochs{GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)}}
			if previewrelay.WriteJSON(ctx, node, previewrelay.Response{ID: q.ID, RequestSHA256: hash, OK: true, Discovery: &result}) != nil {
				return
			}
		}
	}()
	defer func() { node.CloseNow(); <-done }()
	for live, _ := broker.Live("node-a"); !live; live, _ = broker.Live("node-a") {
		select {
		case <-ctx.Done():
			t.Fatal("preview node unavailable", ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	base := "/v1/projects/" + f.project + "/machines/" + machine + "/previews"
	var created struct {
		Preview  machines.PreviewRoute `json:"preview"`
		Origin   string                `json:"origin"`
		Replayed bool                  `json:"replayed"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"first","port":8080}`, 202, &created)
	route := created.Preview
	expectedHost, err := policy.RouteHost(f.project, machine, "first")
	if err != nil || created.Replayed || route.Result == nil || route.Phase != "ready" || route.ExpectedHost != expectedHost ||
		created.Origin != "https://"+route.ExpectedHost+":8443" ||
		route.Discovery.RouteID != route.ID || route.Discovery.MachineID != machine ||
		route.Discovery.ProjectID != f.project || route.Discovery.Port != 8080 ||
		route.Discovery.Protocol != "http-v1" {
		t.Fatal("preview route does not match admission")
	}
	if customer {
		var bound bool
		err := f.db.QueryRowContext(ctx, `SELECT customer_binding_id IS NOT NULL FROM preview_routes WHERE id=$1`, route.ID).Scan(&bound)
		if err != nil || !bound {
			t.Fatal("management created an unbound route", err)
		}
	}
	var replay struct {
		Preview  machines.PreviewRoute `json:"preview"`
		Replayed bool                  `json:"replayed"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"first","port":8080}`, 202, &replay)
	if !replay.Replayed || replay.Preview.ID != created.Preview.ID {
		t.Fatal("unstable replay")
	}
	get := compatibilityGet(t, f)
	var current machines.PreviewRoute
	if err := json.Unmarshal(get(base+"/"+route.ID, 200), &current); err != nil || current.ID != route.ID || current.ExpectedHost != expectedHost || current.Result == nil || *current.Result != *route.Result {
		t.Fatal("preview read differed from admission", err)
	}
	issue := func() string {
		t.Helper()
		var ticket struct {
			Origin string `json:"origin"`
			Token  string `json:"ticket"`
			URL    string `json:"bootstrap_url"`
		}
		terminalPOST(t, f, base+"/"+route.ID+"/bootstrap-tickets", f.token, `{}`, 201, &ticket)
		if ticket.Token == "" || ticket.Origin != created.Origin || ticket.URL != created.Origin+"/_agents/bootstrap" || strings.Contains(ticket.URL, ticket.Token) {
			t.Fatal("unsafe bootstrap")
		}
		return ticket.Token
	}
	// Exercise the real gateway and store with synthetic TLS metadata. Only
	// the management API receives the dashboard session cookie.
	var gateway *previewgateway.Gateway
	attach := f.handler.machines.AttachPreviewAdmitted
	check := f.handler.machines.CheckPreviewAttachment
	if customer {
		for _, origins := range [][2]string{{dashboard, "https://apps.example.net:8443"}, {dashboard, "https://apps.example.org"}, {"https://other.example.com", baseOrigin}} {
			other, err := previeworigin.New(origins[0], origins[1])
			if err != nil {
				t.Fatal(err)
			}
			if bad, err := previewgateway.NewCustomer(ctx, other, f.handler.customerPreview, broker, streamlimit.DefaultShares(), config.DefaultRequestLimits().Preview); err == nil || bad != nil {
				t.Fatal("gateway accepted a different customer policy")
			}
		}
		gateway, e = previewgateway.NewCustomer(ctx, policy, f.handler.customerPreview, broker, streamlimit.DefaultShares(), config.DefaultRequestLimits().Preview)
		attach = f.handler.customerPreview.AttachPreviewAdmitted
		check = f.handler.customerPreview.CheckPreviewAttachment
	} else {
		gateway, e = previewgateway.New(ctx, policy, f.handler.machines, broker, streamlimit.DefaultShares(), config.DefaultRequestLimits().Preview)
	}
	if e != nil {
		t.Fatal(e)
	}
	host, origin := route.ExpectedHost, policy.DashboardOrigin()
	other, e := policy.RouteHost(f.project, machine, "other")
	if e != nil || other == host {
		t.Fatal("invalid alternate route")
	}
	redeem := func(token, authority, sni string, origins ...string) *httptest.ResponseRecorder {
		body := url.Values{"token": {token}}.Encode()
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, previewgateway.BootstrapPath, strings.NewReader(body))
		r.Host = authority + ":8443"
		r.TLS = &tls.ConnectionState{ServerName: sni}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, o := range origins {
			r.Header.Add("Origin", o)
		}
		w := httptest.NewRecorder()
		gateway.ServeHTTP(w, r)
		return w
	}
	refused := func(w *httptest.ResponseRecorder, want int) {
		t.Helper()
		if w.Code != want || len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unsafe preview refusal, status %d want %d", w.Code, want)
		}
	}
	token := issue()
	refused(redeem(token, host, host), 403)
	refused(redeem(token, host, host, "https://other.control.test"), 403)
	refused(redeem(token, host, host, origin, origin), 403)
	refused(redeem(token, host, other, origin), 421)
	refused(redeem(token, other, other, origin), 403)

	// Refused attempts leave the ticket usable exactly once.
	results := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { results <- redeem(token, host, host, origin) }()
	}
	winner, replayed := <-results, <-results
	if winner.Code != http.StatusOK {
		winner, replayed = replayed, winner
	}
	refused(replayed, 403)
	cookies := winner.Result().Cookies()
	if winner.Code != http.StatusOK || winner.Header().Get("Cache-Control") != "no-store" ||
		len(winner.Header().Values("Set-Cookie")) != 1 || len(cookies) != 1 {
		t.Fatalf("expected one successful bootstrap, status %d", winner.Code)
	}
	cookie := cookies[0]
	if cookie.Name != previewgateway.CookieName || cookie.Value == "" || cookie.Value == token || cookie.Value == f.token ||
		cookie.Domain != "" || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode ||
		strings.Contains(winner.Body.String(), cookie.Value) || strings.Contains(winner.Body.String(), token) {
		t.Fatal("unsafe preview cookie or response body")
	}
	// Prove the returned cookie authorized this route before revocation.
	attachment, e := attach(ctx, cookie.Value, host, nil)
	if e != nil || attachment.Identity.RouteID != route.ID {
		t.Fatal("preview cookie did not authorize attachment", e)
	}
	outstanding := issue()
	if outstanding == token {
		t.Fatal("reissued consumed ticket")
	}
	if customer {
		unsent, err := attach(ctx, cookie.Value, host, nil)
		if err != nil {
			t.Fatal("second attachment", err)
		}
		withdraw()
		if err = f.handler.customerPreview.DiscardPreviewAttachment(ctx, cookie.Value, other, unsent.Identity.AttachmentID); !errors.Is(err, machines.ErrUnauthorized) {
			t.Fatal("discard on different host", err)
		}
		if err = f.handler.customerPreview.DiscardPreviewAttachment(ctx, cookie.Value, host, unsent.Identity.AttachmentID); err != nil {
			t.Fatal("discard after withdrawal", err)
		}
		// Refuse the outstanding ticket and the live attachment before route
		// revocation can independently explain either refusal.
		get(base+"/"+route.ID, 409)
		terminalPOST(t, f, base, f.token, `{"key":"after-withdrawal","port":8080}`, 409, nil)
		terminalPOST(t, f, base+"/"+route.ID+"/bootstrap-tickets", f.token, `{}`, 409, nil)
		refused(redeem(outstanding, host, host, origin), 403)
		if _, err := check(ctx, cookie.Value, host, attachment.Identity.AttachmentID); !errors.Is(err, machines.ErrConflict) {
			t.Fatal("withdrawn attachment", err)
		}
		if err = f.handler.customerPreview.ReleasePreviewAttachment(ctx, cookie.Value, host, attachment.Identity.AttachmentID); err != nil {
			t.Fatal("release after withdrawal", err)
		}
	}
	// Withdrawal and attachment release already block access in the customer
	// case. Verify that this request changes the route itself.
	var ready bool
	if err := f.db.QueryRowContext(ctx, `SELECT phase='ready' AND revoked_at IS NULL
		FROM preview_routes WHERE id=$1`, route.ID).Scan(&ready); err != nil || !ready {
		t.Fatal("expected an unrevoked route before owner revocation", err)
	}
	var result machines.PreviewRoute
	terminalPOST(t, f, base+"/"+route.ID+"/revoke", f.token, `{}`, 200, &result)
	if result.ID != route.ID || result.Phase != "revoked" || result.RevokedAt == nil || result.RevokedAt.IsZero() {
		t.Fatal("unexpected preview revocation response")
	}
	var revokedAt time.Time
	if err := f.db.QueryRowContext(ctx, `SELECT revoked_at FROM preview_routes
		WHERE id=$1 AND phase='revoked' AND revoked_at IS NOT NULL`, route.ID).Scan(&revokedAt); err != nil || !revokedAt.Equal(*result.RevokedAt) {
		t.Fatal("stored revocation differs from the response", err)
	}
	terminalPOST(t, f, base+"/"+route.ID+"/bootstrap-tickets", f.token, `{}`, 409, nil)
	refused(redeem(outstanding, host, host, origin), 403)
	if _, err := check(ctx, cookie.Value, host, attachment.Identity.AttachmentID); !errors.Is(err, machines.ErrConflict) {
		t.Fatal("expected revoked attachment", err)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	r.Host = host + ":8443"
	r.TLS = &tls.ConnectionState{ServerName: host}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	gateway.ServeHTTP(w, r)
	refused(w, 409)
	select {
	case <-unexpectedOpen:
		t.Fatal("revoked preview reached the node")
	default:
	}
	var sessions, attachments, revoked int
	if e := f.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM preview_browser_sessions WHERE preview_id=$1),
		count(*), count(revoked_at) FROM preview_attachments WHERE preview_id=$1`, route.ID).Scan(&sessions, &attachments, &revoked); e != nil {
		t.Fatal(e)
	}
	if sessions != 1 || attachments != 1 || revoked != 1 {
		t.Fatalf("sessions=%d attachments=%d revoked=%d", sessions, attachments, revoked)
	}
}
