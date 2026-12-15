//go:build integration

package httpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"github.com/shapehost/shapebox/internal/streamlimit"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
	f, machine, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	broker := previewrelay.New(ctx)
	policy, e := previeworigin.New("https://console.control.test", "https://apps.preview.test:8443")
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
	go func() {
		defer close(done)
		for {
			var q previewrelay.Request
			if previewrelay.ReadJSON(ctx, node, &q) != nil {
				return
			}
			_, hash, e := q.Binding()
			if e != nil || q.Discovery == nil {
				return
			}
			result := guestpreview.DiscoveryResult{Version: 1, Discovery: *q.Discovery, RequestSHA256: hash, Epochs: guestpreview.Epochs{GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)}}
			if previewrelay.WriteJSON(ctx, node, previewrelay.Response{ID: q.ID, RequestSHA256: hash, OK: true, Discovery: &result}) != nil {
				return
			}
		}
	}()
	defer func() { node.CloseNow(); <-done }()
	base := "/v1/projects/" + f.project + "/machines/" + machine + "/previews"
	var created struct {
		Preview  machines.PreviewRoute `json:"preview"`
		Origin   string                `json:"origin"`
		Replayed bool                  `json:"replayed"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"first","port":8080}`, 202, &created)
	route := created.Preview
	if route.Result == nil || route.Phase != "ready" || route.ExpectedHost == "" ||
		created.Origin != "https://"+route.ExpectedHost+":8443" ||
		route.Discovery.RouteID != route.ID || route.Discovery.MachineID != machine ||
		route.Discovery.ProjectID != f.project || route.Discovery.Port != 8080 ||
		route.Discovery.Protocol != "http-v1" {
		t.Fatal("preview route does not match admission")
	}
	var replay struct {
		Preview  machines.PreviewRoute `json:"preview"`
		Replayed bool                  `json:"replayed"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"first","port":8080}`, 202, &replay)
	if !replay.Replayed || replay.Preview.ID != created.Preview.ID {
		t.Fatal("unstablereplay")
	}
	var ticket struct {
		Origin string `json:"origin"`
		Token  string `json:"ticket"`
		URL    string `json:"bootstrap_url"`
	}
	terminalPOST(t, f, base+"/"+created.Preview.ID+"/bootstrap-tickets", f.token, `{}`, 201, &ticket)
	if ticket.Token == "" || ticket.Origin != created.Origin || ticket.URL != created.Origin+"/_agents/bootstrap" || strings.Contains(ticket.URL, ticket.Token) {
		t.Fatal("unsafebootstrap")
	}
	terminalPOST(t, f, base+"/"+created.Preview.ID+"/revoke", f.token, `{}`, 200, nil)
	terminalPOST(t, f, base+"/"+created.Preview.ID+"/bootstrap-tickets", f.token, `{}`, 409, nil)
}
