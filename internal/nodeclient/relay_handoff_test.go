package nodeclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

func relayTestIdentity(t *testing.T, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
}

func waitFor(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func relayDiscoveryRequest(t *testing.T) terminalrelay.Request {
	t.Helper()
	q := relayRequest(t, strings.Repeat("a", 32))
	return terminalrelay.Request{Discovery: q.Discovery, Grant: q.Grant}
}

// A local certificate rotation dials the successor with the new certificate
// before the old connection closes: a request in flight on the old connection
// completes, new requests reach the successor, the old connection drains, and
// the supervisor reports no relay failure.
func TestTerminalRelayRotationMakesBeforeBreaking(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	broker := terminalrelay.New(ctx)
	defer broker.Close()
	var mu sync.Mutex
	var seen [][32]byte
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/terminal-relay" || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(404)
			return
		}
		mu.Lock()
		seen = append(seen, sha256.Sum256(r.TLS.PeerCertificates[0].Raw))
		mu.Unlock()
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
		if e != nil {
			return
		}
		broker.ServeNode(r.Context(), "node-test", c, func(context.Context) error { return nil })
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.TLS.Certificates[0].Certificate[0]})
	oldCert, oldKey := relayTestIdentity(t, 1)
	newCert, newKey := relayTestIdentity(t, 2)
	c := &Client{cfg: Config{TerminalRelay: true, HelperSocket: "/tmp/unused-helper.sock", ServerURL: server.URL}, rootPEM: root, state: state{NodeID: "node-test", CertificatePEM: oldCert, KeyPEM: oldKey}}
	c.relays.grace = 200 * time.Millisecond
	c.relays.wait = 300 * time.Millisecond
	var holdNext atomic.Bool
	holdNext.Store(true)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	c.runtimePTYDiscovery = func(ctx context.Context, _ string, d guestpty.Discovery, _ executiongrant.Grant) (guestpty.DiscoveryResult, error) {
		if holdNext.CompareAndSwap(true, false) {
			entered <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return guestpty.DiscoveryResult{}, ctx.Err()
			}
		}
		return relayResult(d), nil
	}
	c.runtimePTY = func(context.Context, string, guestpty.Request, executiongrant.Grant) (guestpty.Result, error) {
		return guestpty.Result{}, errors.New("unused")
	}
	var retries atomic.Int32
	done := make(chan struct{})
	go func() { defer close(done); c.RunTerminalRelay(ctx, func() { retries.Add(1) }) }()
	defer func() { cancel(); <-done }()
	waitFor(t, 5*time.Second, "first connection", func() bool { live, draining := broker.Live("node-test"); return live && draining == 0 })

	first := make(chan error, 1)
	go func() { _, e := broker.Call(ctx, "node-test", relayDiscoveryRequest(t)); first <- e }()
	<-entered
	c.mu.Lock()
	c.state.CertificatePEM, c.state.KeyPEM = newCert, newKey
	c.mu.Unlock()
	waitFor(t, 5*time.Second, "successor before break", func() bool { live, draining := broker.Live("node-test"); return live && draining == 1 })
	block, _ := pem.Decode(newCert)
	mu.Lock()
	if len(seen) != 2 || seen[1] != sha256.Sum256(block.Bytes) {
		t.Fatal("successor did not use the rotated certificate", len(seen))
	}
	mu.Unlock()
	if _, e := broker.Call(ctx, "node-test", relayDiscoveryRequest(t)); e != nil {
		t.Fatal("new request did not reach the successor", e)
	}
	if c.relays.handedOver(ctx, newCert) {
		t.Fatal("handoff reported while the old connection carries a request")
	}
	close(release)
	select {
	case e := <-first:
		if e != nil {
			t.Fatal("in-flight request lost across rotation", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight request stalled")
	}
	waitFor(t, 5*time.Second, "old connection drained", func() bool { live, draining := broker.Live("node-test"); return live && draining == 0 })
	if !c.relays.handedOver(ctx, newCert) {
		t.Fatal("handoff not reported after drain")
	}
	if retries.Load() != 0 {
		t.Fatal("rotation reported as a relay failure", retries.Load())
	}
}

// The deployed relay (RunTerminalRelay -> terminalRelayOnce) answers a broker
// call while the client lock is held, as by a heartbeat or a runtime start.
// TestTerminalRelayDispatchDoesNotWaitForLifecycleLock covers the check alone;
// this covers its wiring into the connection the node agent runs.
func TestTerminalRelayConnectionServesWhileClientLockHeld(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	broker := terminalrelay.New(ctx)
	defer broker.Close()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/nodes/terminal-relay" || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(404)
			return
		}
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
		if e != nil {
			return
		}
		broker.ServeNode(r.Context(), "node-test", c, func(context.Context) error { return nil })
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.TLS.Certificates[0].Certificate[0]})
	cert, key := relayTestIdentity(t, 1)
	c := &Client{cfg: Config{TerminalRelay: true, HelperSocket: "/tmp/unused-helper.sock", ServerURL: server.URL}, rootPEM: root, state: state{NodeID: "node-test", CertificatePEM: cert, KeyPEM: key}}
	var calls atomic.Int32
	c.runtimePTYDiscovery = func(ctx context.Context, _ string, d guestpty.Discovery, _ executiongrant.Grant) (guestpty.DiscoveryResult, error) {
		calls.Add(1)
		return relayResult(d), nil
	}
	c.runtimePTY = func(context.Context, string, guestpty.Request, executiongrant.Grant) (guestpty.Result, error) {
		return guestpty.Result{}, errors.New("unused")
	}
	done := make(chan struct{})
	go func() { defer close(done); c.RunTerminalRelay(ctx, func() {}) }()
	defer func() { cancel(); <-done }()
	waitFor(t, 5*time.Second, "relay connection", func() bool { live, _ := broker.Live("node-test"); return live })

	c.mu.Lock()
	callCtx, stop := context.WithTimeout(ctx, 3*time.Second)
	_, e := broker.Call(callCtx, "node-test", relayDiscoveryRequest(t))
	stop()
	c.mu.Unlock()
	if e != nil || calls.Load() != 1 {
		t.Fatal("relay request waited for the client lock", e, calls.Load())
	}
}

// The supervisor keeps a stale connection serving while its successor cannot
// connect, and reports only failures of the current connection.
func TestRelaySupervisorRetriesSuccessorWithoutBreaking(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := &Client{}
	var attempts atomic.Int32
	drained := make(chan struct{})
	stale := make(chan struct{})
	connectedThird := make(chan struct{})
	var retries atomic.Int32
	attempt := func(ctx context.Context, link relayLink) error {
		switch attempts.Add(1) {
		case 1:
			link.up([]byte("old"))
			<-stale
			link.successor()
			select {
			case <-link.drain:
				close(drained)
				return errors.New("drained")
			case <-ctx.Done():
				return ctx.Err()
			}
		case 2:
			return errors.New("successor dial failed")
		default:
			link.up([]byte("new"))
			close(connectedThird)
			<-ctx.Done()
			return ctx.Err()
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); c.runRelay(ctx, attempt, func() { retries.Add(1) }) }()
	close(stale)
	select {
	case <-drained:
		t.Fatal("old connection drained before a successor connected")
	case <-connectedThird:
	case <-ctx.Done():
		t.Fatal("successor never connected")
	}
	select {
	case <-drained:
	case <-time.After(2 * time.Second):
		t.Fatal("old connection not drained after successor connected")
	}
	if retries.Load() != 1 {
		t.Fatal("want one reported failure for the failed successor dial", retries.Load())
	}
	cancel()
	<-done
}

// Rotate defers the acknowledgement, which retires the old certificate, while
// a connected relay still uses it, and acknowledges once relays handed over or
// the bound passed.
func TestRotateAcknowledgesOnlyAfterRelayHandoff(t *testing.T) {
	ca, key, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.LoadIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	const node = "0123456789abcdef0123456789abcdef"
	var mu sync.Mutex
	acks := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var input map[string]string
		if json.NewDecoder(r.Body).Decode(&input) != nil {
			http.Error(w, "bad", 400)
			return
		}
		switch r.URL.Path {
		case "/v1/node-enrollments/redeem", "/v1/nodes/rotate":
			csr, e := nodepki.ParseCSR([]byte(input["csr_pem"]))
			if e != nil {
				http.Error(w, "bad", 400)
				return
			}
			cert, _, e := issuer.Issue(csr, node, "lab")
			if e != nil {
				http.Error(w, "bad", 500)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"node_id": node, "certificate_pem": string(cert), "ca_pem": string(ca)})
		case "/v1/nodes/rotate/ack":
			acks++
			json.NewEncoder(w).Encode(map[string]bool{"acknowledged": true})
		default:
			http.NotFound(w, r)
		}
	}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	c, err := Open(Config{ServerURL: server.URL, ServerCAFile: write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), NodeCAFile: write("node.pem", ca), TicketFile: write("ticket", []byte("test-ticket")), StateDirectory: filepath.Join(dir, "state")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.EnsureEnrolled(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.relays.wait = 200 * time.Millisecond
	c.relays.bound = time.Hour
	old := &relayRun{}
	c.relays.connect(old, c.state.CertificatePEM)
	if err = c.Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.state.Pending == nil || !c.state.Pending.Installed || acks != 0 {
		t.Fatal("acknowledged while a relay still used the old certificate", acks)
	}
	if due, e := c.RotationDue(); e != nil || !due {
		t.Fatal("deferred acknowledgement not retried", e)
	}
	successor := &relayRun{}
	c.relays.connect(successor, c.state.CertificatePEM)
	if err = c.Rotate(context.Background()); err != nil || acks != 0 {
		t.Fatal("acknowledged before the old relay drained", err, acks)
	}
	c.relays.forget(old)
	if err = c.Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.state.Pending != nil || acks != 1 {
		t.Fatal("handoff did not acknowledge", acks)
	}

	// A relay that never hands over delays the acknowledgement only up to the
	// bound, which stays inside the control plane's rotation overlap.
	stuck := &relayRun{}
	c.relays.connect(stuck, c.state.CertificatePEM)
	c.relays.bound = 300 * time.Millisecond
	c.relays.wait = 100 * time.Millisecond
	if err = c.Rotate(context.Background()); err != nil || acks != 1 || c.state.Pending == nil {
		t.Fatal("first deferral", err, acks)
	}
	time.Sleep(400 * time.Millisecond)
	if err = c.Rotate(context.Background()); err != nil || acks != 2 || c.state.Pending != nil {
		t.Fatal("bounded acknowledgement", err, acks)
	}
	if relayHandoffBound >= 5*time.Minute {
		t.Fatal("handoff bound must stay inside the five-minute rotation overlap")
	}
}
