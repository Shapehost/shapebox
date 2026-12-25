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
	"sync/atomic"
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
	runPreviewScenario(t, sharedManagement)
}

func TestCustomerPreviewManagement(t *testing.T) {
	runPreviewScenario(t, customerManagement)
}

// Use the configured HTTPS dashboard origin and host-only session cookie.
// The loopback fixture supplies the authenticated owner and running machine.
func customerPreviewDashboard(t *testing.T, f *eventFixture, ctx context.Context, broker *previewrelay.Broker, policy previeworigin.Policy, binding *machines.CustomerPreview) *Handler {
	t.Helper()
	newDashboard := func(store *machines.Store) *Handler {
		t.Helper()
		h, err := NewWithMachines(f.service, config.Config{
			Listen: "127.0.0.1:443", ExternalOrigin: policy.DashboardOrigin(),
			DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key",
		}, nil, store)
		if err != nil {
			t.Fatal(err)
		}
		return h.(*Handler)
	}
	csp := func(h *Handler) string {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, policy.DashboardOrigin()+"/", nil))
		if w.Code != http.StatusOK {
			t.Fatal("dashboard unavailable", w.Code)
		}
		return w.Header().Get("Content-Security-Policy")
	}
	h := newDashboard(f.handler.machines)
	before := csp(h)
	if !strings.HasSuffix(before, "form-action 'self'") {
		t.Fatal("unexpected initial form destinations", before)
	}
	refuse := func(lifetime context.Context, target *Handler, candidate previeworigin.Policy, customer *machines.CustomerPreview) {
		t.Helper()
		if EnableCustomerPreviewRelay(target, broker, lifetime, &candidate, customer) == nil ||
			target.previewBroker != nil || target.previewPolicy != nil || target.customerPreview != nil ||
			target.previewManagementSlots != nil || target.previewControlSlots != nil || target.previewDataSlots != nil ||
			target.previewContext != nil || target.revocations != nil || csp(target) != before {
			t.Fatal("invalid customer setup accepted or changed the dashboard")
		}
	}
	refuse(ctx, h, policy, nil)
	stopped, stop := context.WithCancel(ctx)
	stop()
	refuse(stopped, h, policy, binding)
	refuse(ctx, newDashboard(machines.NewStore(f.db)), policy, binding)
	for _, pair := range [][2]string{
		{policy.DashboardOrigin(), "https://apps.example.net:8443"},
		{policy.DashboardOrigin(), "https://apps.example.org"},
		{policy.DashboardOrigin() + ":9443", policy.BaseOrigin()},
	} {
		other, err := previeworigin.New(pair[0], pair[1])
		if err != nil {
			t.Fatal(err)
		}
		refuse(ctx, h, other, binding)
	}
	input := policy
	if err := EnableCustomerPreviewRelay(h, broker, ctx, &input, binding); err != nil {
		t.Fatal(err)
	}
	input = previeworigin.Policy{}
	slots := h.previewManagementSlots
	if EnableCustomerPreviewRelay(h, broker, ctx, &policy, binding) == nil || EnablePreviewRelay(h, broker, ctx, &policy) == nil ||
		h.customerPreview != binding || slots == nil || h.previewManagementSlots != slots || csp(h) != before+" https://*.apps.example.org:8443" {
		t.Fatal("customer setup did not retain the single reviewed form destination and capacity pool")
	}
	shared := newDashboard(f.handler.machines)
	if err := EnablePreviewRelay(shared, broker, ctx, &policy); err != nil {
		t.Fatal(err)
	}
	if EnableCustomerPreviewRelay(shared, broker, ctx, &policy, binding) == nil || shared.customerPreview != nil {
		t.Fatal("customer setup replaced a shared relay")
	}
	return h
}

type previewScenario int

const (
	sharedManagement previewScenario = iota
	customerManagement
	customerBrowser
	customerFreshBrowser
	customerSQLWithdrawal
	customerOperatorWithdrawal
	customerListenerCancel
	customerFutureHeartbeat
)

func TestCustomerPreviewStreamWithdrawal(t *testing.T) {
	t.Run("future heartbeat", func(t *testing.T) { runPreviewScenario(t, customerFutureHeartbeat) })
	t.Run("listener cancel", func(t *testing.T) { runPreviewScenario(t, customerListenerCancel) })
	t.Run("sql", func(t *testing.T) { runPreviewScenario(t, customerSQLWithdrawal) })
	t.Run("operator", func(t *testing.T) { runPreviewScenario(t, customerOperatorWithdrawal) })
}

func runPreviewScenario(t *testing.T, scenario previewScenario) {
	t.Helper()
	customer := scenario != sharedManagement
	fresh := scenario == customerFreshBrowser
	browser := scenario == customerBrowser || fresh
	listenerOnly := scenario == customerListenerCancel
	streaming := listenerOnly || scenario == customerFutureHeartbeat || scenario == customerSQLWithdrawal || scenario == customerOperatorWithdrawal
	f, machine, _, identity := terminalRunningWithIdentity(t, newEventFixture(t))
	timeout := 15 * time.Second
	if browser {
		timeout = time.Minute
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	broker := previewrelay.New(ctx)
	dashboard, baseOrigin := "https://console.control.test", "https://apps.preview.test:8443"
	var withdraw func()
	var binding *machines.CustomerPreview
	var customerHandler *Handler
	if customer {
		// Customer registration needs known ICANN suffixes on all three sites.
		dashboard, baseOrigin = "https://console.example.com", "https://apps.example.org:8443"
		p, err := f.service.Authenticate(ctx, f.token)
		if err != nil {
			t.Fatal(err)
		}
		binding, withdraw = machines.CustomerHTTPWithdrawalFixture(t, f.handler.machines, p, ctx, f.project, dashboard, "https://apps.example.net:8443", baseOrigin, scenario == customerOperatorWithdrawal)
	}
	policy, e := previeworigin.New(dashboard, baseOrigin)
	if e != nil {
		t.Fatal(e)
	}
	post := func(path, body string, status int, out any) {
		t.Helper()
		terminalPOST(t, f, path, f.token, body, status, out)
	}
	get := compatibilityGet(t, f)
	if customer {
		h := customerPreviewDashboard(t, f, ctx, broker, policy, binding)
		customerHandler = h
		// compatibilityGet uses only the URL to construct an in-process
		// request. Both verbs use synthetic TLS metadata for the same host.
		get = compatibilityGet(t, &eventFixture{handler: h, token: f.token, server: &httptest.Server{URL: dashboard}})
		post = func(path, body string, status int, out any) {
			t.Helper()
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, dashboard+path, strings.NewReader(body))
			r.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: f.token})
			r.Header.Set("Origin", dashboard)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("POST %s returned %d, want %d with non-cacheable JSON", path, w.Code, status)
			}
			if out != nil {
				if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
					t.Fatal(err)
				}
			}
		}
	} else {
		f.handler.previewBroker = broker
		f.handler.previewContext = ctx
		f.handler.previewPolicy = &policy
		f.handler.previewManagementSlots = streamlimit.New(previewManagementCapacity, streamlimit.DefaultShares())
	}
	// Use only the enrolled test leaf as the client trust anchor. The
	// node client trusts only the temporary loopback server certificate.
	roots := x509.NewCertPool()
	roots.AddCert(identity.Leaf)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || !r.TLS.VerifiedChains[0][0].Equal(identity.Leaf) {
			t.Error("relay did not authenticate the enrolled leaf")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if customer {
			customerHandler.ServeHTTP(w, r)
			return
		}
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
		if err == nil {
			broker.ServeNode(r.Context(), "node-a", r.TLS.PeerCertificates[0], c, func(context.Context) error { return nil })
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	nodeURL := "wss" + strings.TrimPrefix(server.URL, "https")
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{identity}
	transport.Proxy = nil
	client := &http.Client{Transport: transport}
	defer client.CloseIdleConnections()
	nodeHost := ""
	if customer {
		nodeHost = customerHandler.host
		// Use the same trusted server without presenting the node identity.
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/v1/nodes/preview-relay", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = nodeHost
		resp, err := server.Client().Do(req)
		if resp != nil {
			resp.Body.Close()
			t.Fatal("missing node certificate reached HTTP")
		}
		if err == nil || !strings.Contains(err.Error(), "certificate required") {
			t.Fatal("expected a TLS certificate request refusal", err)
		}

	}
	node, _, e := websocket.Dial(ctx, nodeURL+"/v1/nodes/preview-relay", &websocket.DialOptions{HTTPClient: client, Host: nodeHost, Subprotocols: []string{previewrelay.ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	expectedHost, err := policy.RouteHost(f.project, machine, "first")
	if err != nil {
		t.Fatal(err)
	}
	// Fresh admission uses the dashboard's own random request key. Check
	// the host against the stored binding before accepting any browser traffic.
	routeHost := func() string {
		if !fresh {
			return expectedHost
		}
		var key, host string
		err := f.db.QueryRowContext(ctx, `SELECT request_key,expected_host FROM preview_routes
    WHERE project_id=$1 AND machine_id=$2 AND customer_binding_id IS NOT NULL AND phase='ready'`, f.project, machine).Scan(&key, &host)
		want, e := policy.RouteHost(f.project, machine, key)
		if err != nil || e != nil || want != host || len(key) != 32 {
			return ""
		}
		return host
	}
	var discoveries atomic.Int32
	var guest *customerGuest
	if browser || streaming {
		guest = newCustomerGuest(t, ctx, client, nodeURL, nodeHost, routeHost, streaming)
	}
	done := make(chan struct{})
	unexpectedOpen := make(chan struct{})
	go func() {
		defer close(done)
		var result guestpreview.DiscoveryResult
		for {
			var q previewrelay.Request
			if previewrelay.ReadJSON(ctx, node, &q) != nil {
				return
			}
			_, hash, e := q.Binding()
			if e != nil {
				close(unexpectedOpen)
				return
			}
			response := previewrelay.Response{ID: q.ID, RequestSHA256: hash, OK: true}
			if q.Discovery != nil {
				discoveries.Add(1)
				result = guestpreview.DiscoveryResult{Version: 1, Discovery: *q.Discovery, RequestSHA256: hash, Epochs: guestpreview.Epochs{GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)}}
				response.Discovery = &result
			} else if guest == nil || !guest.handle(q, hash, result) {
				close(unexpectedOpen)
				return
			}
			if previewrelay.WriteJSON(ctx, node, response) != nil {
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
	// Check the browser request against the only stored route and live
	// session before any other ticket is issued.
	verifyBrowserRoute := func(submitted, originalID string) {
		t.Helper()
		guest.verify(t)
		var ok bool
		err := f.db.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(r.expected_host=$3 AND r.request_key=$4 AND ($5::text='' OR r.id=$5) AND r.customer_binding_id IS NOT NULL
      AND r.phase='ready' AND r.revoked_at IS NULL AND r.expires_at>clock_timestamp()
      AND (SELECT count(*)=1 AND bool_and(revoked_at IS NULL AND expires_at>clock_timestamp()) FROM preview_browser_sessions WHERE preview_id=r.id)
      AND (SELECT count(*)=1 AND bool_and(consumed_at IS NOT NULL) FROM preview_tickets WHERE preview_id=r.id)
      AND (SELECT count(*)=1 AND bool_and(revoked_at IS NOT NULL) FROM preview_attachments WHERE preview_id=r.id))
      FROM preview_routes r WHERE project_id=$1 AND machine_id=$2`, f.project, machine, routeHost(), submitted, originalID).Scan(&ok)
		if err != nil || !ok || discoveries.Load() != 1 {
			t.Fatal("expected one bound browser route, discovery, consumed ticket and released attachment", discoveries.Load(), err)
		}
	}
	if fresh {
		gateway, err := previewgateway.NewCustomer(ctx, policy, binding, broker, streamlimit.DefaultShares(), config.DefaultRequestLimits().Preview)
		if err != nil {
			t.Fatal(err)
		}
		withdrawAfterRelease := func() {
			var released bool
			err := f.db.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(a.revoked_at IS NOT NULL)
 FROM preview_attachments a JOIN preview_routes r ON r.id=a.preview_id WHERE r.expected_host=$1`, routeHost()).Scan(&released)
			if err != nil || !released {
				t.Fatal("expected browser attachment release before withdrawal", err)
			}
			withdraw()
		}
		_, submitted := runCustomerBrowser(t, ctx, customerHandler, gateway, f.token, f.project, machine, "", routeHost, withdrawAfterRelease)
		select {
		case <-unexpectedOpen:
			t.Fatal("withdrawn browser request reached the node")
		default:
		}
		if live, _ := broker.Live("node-a"); !live {
			t.Fatal("node disconnected during withdrawal")
		}
		verifyBrowserRoute(submitted, "")
		return
	}
	var created struct {
		Preview  machines.PreviewRoute `json:"preview"`
		Origin   string                `json:"origin"`
		Replayed bool                  `json:"replayed"`
	}
	post(base, `{"key":"first","port":8080}`, 202, &created)
	route := created.Preview
	if created.Replayed || route.Result == nil || route.Phase != "ready" || route.ExpectedHost != expectedHost ||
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
	post(base, `{"key":"first","port":8080}`, 202, &replay)
	if !replay.Replayed || replay.Preview.ID != created.Preview.ID {
		t.Fatal("unstable replay")
	}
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
		post(base+"/"+route.ID+"/bootstrap-tickets", `{}`, 201, &ticket)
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
			if bad, err := previewgateway.NewCustomer(ctx, other, binding, broker, streamlimit.DefaultShares(), config.DefaultRequestLimits().Preview); err == nil || bad != nil {
				t.Fatal("gateway accepted a different customer policy")
			}
		}
		gateway, e = previewgateway.NewCustomer(ctx, policy, binding, broker, streamlimit.DefaultShares(), config.DefaultRequestLimits().Preview)
		attach = binding.AttachPreviewAdmitted
		check = binding.CheckPreviewAttachment
	} else {
		gateway, e = previewgateway.New(ctx, policy, f.handler.machines, broker, streamlimit.DefaultShares(), config.DefaultRequestLimits().Preview)
	}
	if e != nil {
		t.Fatal(e)
	}
	host, origin := route.ExpectedHost, policy.DashboardOrigin()
	if scenario == customerManagement {
		verifyCustomerCutoff(t, ctx, gateway, host)
	}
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
	var browserCookie *http.Cookie
	wantSessions, wantAttachments := 1, 1
	if browser {
		if customerHandler == nil {
			t.Fatal("customer dashboard required")
		}
		var submitted string
		browserCookie, submitted = runCustomerBrowser(t, ctx, customerHandler, gateway, f.token, f.project, machine, host, routeHost, nil)
		verifyBrowserRoute(submitted, route.ID)
		wantAttachments++
		wantSessions++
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
	denyPage := func(cookie *http.Cookie) {
		t.Helper()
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
			t.Fatal("refused preview reached the node")
		default:
		}
	}
	if streaming {
		// Check the same attachment on both sides of withdrawal. Neither a
		// route revoke nor an expired lease can explain the interruption.
		var activeID string
		customerStreamWithdrawal(t, ctx, gateway, host, cookie, listenerOnly, func() {
			if err := f.db.QueryRowContext(ctx, `SELECT id FROM preview_attachments WHERE preview_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()+interval '4 seconds'`, route.ID).Scan(&activeID); err != nil {
				t.Fatal("missing live attachment", err)
			}
			if scenario == customerFutureHeartbeat {
				// Change only the heartbeat while the stream and both approvals are live.
				if _, err := f.db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '1 hour' WHERE id='node-a'`); err != nil {
					t.Fatal(err)
				}
			} else if !listenerOnly {
				withdraw()
			}
		})
		guest.verify(t)
		if listenerOnly {
			// The same customer route must still pass both approval checks.
			get(base+"/"+route.ID, 200)
		} else {
			denyPage(cookie)
		}
		var released bool
		if err := f.db.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(a.id=$2 AND a.revoked_at IS NOT NULL AND a.expires_at>clock_timestamp()
 AND r.phase='ready' AND r.expires_at>clock_timestamp() AND b.revoked_at IS NULL AND b.expires_at>clock_timestamp())
 FROM preview_attachments a JOIN preview_routes r ON r.id=a.preview_id
 JOIN preview_browser_sessions b ON b.id=a.session_id WHERE r.id=$1`, route.ID, activeID).Scan(&released); err != nil || !released {
			t.Fatal("expected release before expiry with a live route and session", err)
		}
		if scenario == customerFutureHeartbeat {
			if _, err := f.db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id='node-a'`); err != nil {
				t.Fatal(err)
			}
			next, err := attach(ctx, cookie.Value, host, nil)
			if err != nil || next.Identity.RouteID != route.ID || next.Identity.AttachmentID == activeID {
				t.Fatal("fresh heartbeat did not restore attachment eligibility", err)
			}
			if err := binding.ReleasePreviewAttachment(ctx, cookie.Value, host, next.Identity.AttachmentID); err != nil {
				t.Fatal(err)
			}
		}
		return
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
		exchange := customerBootstrapConnection(t, ctx, gateway, host, origin)
		extra := issue()
		if extra == outstanding || extra == token {
			t.Fatal("duplicate TLS bootstrap ticket")
		}
		exchange(extra, other, http.StatusMisdirectedRequest)
		exchange(extra, host, http.StatusOK)
		exchange(extra, host, http.StatusForbidden)
		wantSessions++

		unsent, err := attach(ctx, cookie.Value, host, nil)
		if err != nil {
			t.Fatal("second attachment", err)
		}
		withdraw()
		denyPage(cookie)
		if browser {
			denyPage(browserCookie)
		}
		exchange(outstanding, host, http.StatusForbidden)
		if err = binding.DiscardPreviewAttachment(ctx, cookie.Value, other, unsent.Identity.AttachmentID); !errors.Is(err, machines.ErrUnauthorized) {
			t.Fatal("discard on different host", err)
		}
		if err = binding.DiscardPreviewAttachment(ctx, cookie.Value, host, unsent.Identity.AttachmentID); err != nil {
			t.Fatal("discard after withdrawal", err)
		}
		// Refuse the outstanding ticket and the live attachment before route
		// revocation can independently explain either refusal.
		get(base+"/"+route.ID, 409)
		post(base, `{"key":"after-withdrawal","port":8080}`, 409, nil)
		post(base+"/"+route.ID+"/bootstrap-tickets", `{}`, 409, nil)
		refused(redeem(outstanding, host, host, origin), 403)
		if _, err := check(ctx, cookie.Value, host, attachment.Identity.AttachmentID); !errors.Is(err, machines.ErrConflict) {
			t.Fatal("withdrawn attachment", err)
		}
		if err = binding.ReleasePreviewAttachment(ctx, cookie.Value, host, attachment.Identity.AttachmentID); err != nil {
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
	post(base+"/"+route.ID+"/revoke", `{}`, 200, &result)
	if result.ID != route.ID || result.Phase != "revoked" || result.RevokedAt == nil || result.RevokedAt.IsZero() {
		t.Fatal("unexpected preview revocation response")
	}
	var revokedAt time.Time
	if err := f.db.QueryRowContext(ctx, `SELECT revoked_at FROM preview_routes
		WHERE id=$1 AND phase='revoked' AND revoked_at IS NOT NULL`, route.ID).Scan(&revokedAt); err != nil || !revokedAt.Equal(*result.RevokedAt) {
		t.Fatal("stored revocation differs from the response", err)
	}
	post(base+"/"+route.ID+"/bootstrap-tickets", `{}`, 409, nil)
	refused(redeem(outstanding, host, host, origin), 403)
	if _, err := check(ctx, cookie.Value, host, attachment.Identity.AttachmentID); !errors.Is(err, machines.ErrConflict) {
		t.Fatal("expected revoked attachment", err)
	}
	denyPage(cookie)
	var sessions, attachments, revoked int
	if e := f.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM preview_browser_sessions WHERE preview_id=$1),
		count(*), count(revoked_at) FROM preview_attachments WHERE preview_id=$1`, route.ID).Scan(&sessions, &attachments, &revoked); e != nil {
		t.Fatal(e)
	}
	if sessions != wantSessions || attachments != wantAttachments || revoked != wantAttachments {
		t.Fatalf("sessions=%d attachments=%d revoked=%d", sessions, attachments, revoked)
	}
}

// End the relay after routing, while the handler is still decoding the body.
type stopRelayBody struct {
	io.Reader
	stop context.CancelFunc
}

func (b stopRelayBody) Read(buf []byte) (int, error) {
	b.stop()
	return b.Reader.Read(buf)
}

func TestCustomerPreviewShutdownDuringUpload(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	ctx := t.Context()
	p, err := f.service.Authenticate(ctx, f.token)
	if err != nil {
		t.Fatal(err)
	}
	dashboard, origin := "https://console.example.com", "https://apps.example.org:8443"
	binding, _ := machines.CustomerHTTPFixture(t, f.handler.machines, p, ctx, f.project, dashboard, "https://apps.example.net:8443", origin)
	policy, err := previeworigin.New(dashboard, origin)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, path, body string }{
		{"create", "", `{"key":"late","port":8080}`},
		{"revoke", "/" + strings.Repeat("a", 32) + "/revoke", "{}"},
		{"bootstrap-tickets", "/" + strings.Repeat("a", 32) + "/bootstrap-tickets", "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lifetime, stop := context.WithCancel(ctx)
			defer stop()
			h := customerPreviewDashboard(t, f, lifetime, previewrelay.New(lifetime), policy, binding)
			path := dashboard + "/v1/projects/" + f.project + "/machines/" + machine + "/previews" + tc.path
			body := stopRelayBody{strings.NewReader(tc.body), stop}
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, path, body)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			if !h.previewRequest(w, r, p) || lifetime.Err() == nil || ctx.Err() != nil || w.Code != http.StatusNotFound {
				t.Fatal("late upload reached management", w.Code, lifetime.Err(), ctx.Err())
			}
		})
	}
}
