package nodeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/terminalrelay"
	"github.com/coder/websocket"
)

func relayRequest(t *testing.T, id string) terminalrelay.Request {
	t.Helper()
	d := guestpty.Discovery{Version: 1, ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "node-test", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1}
	h, _ := d.SHA256()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	grant, e := signer.SignPTYDiscovery(h, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	return terminalrelay.Request{Sequence: 1, Version: 1, ID: id, Discovery: &d, Grant: grant}
}
func relayResult(d guestpty.Discovery) guestpty.DiscoveryResult {
	h, _ := d.SHA256()
	return guestpty.DiscoveryResult{Version: 1, RequestSHA256: h, AgentEpoch: strings.Repeat("a", 32), Capability: guestpty.Capability}
}
func relayPair(t *testing.T, helper terminalRelayHelper, current func() bool) (*websocket.Conn, context.Context, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	done := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"agents-cloud-node-terminal-v1"}})
		if e != nil {
			done <- e
			return
		}
		done <- terminalRelaySession(ctx, conn, "node-test", helper, current)
	}))
	t.Cleanup(func() { cancel(); server.Close() })
	conn, _, e := websocket.Dial(ctx, server.URL, &websocket.DialOptions{Subprotocols: []string{"agents-cloud-node-terminal-v1"}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { conn.CloseNow() })
	return conn, ctx, done
}
func relaySend(t *testing.T, ctx context.Context, conn *websocket.Conn, q terminalrelay.Request) {
	t.Helper()
	raw, e := json.Marshal(q)
	if e != nil {
		t.Fatal(e)
	}
	if e = conn.Write(ctx, websocket.MessageText, raw); e != nil {
		t.Fatal(e)
	}
}

func TestTerminalRelayValidResponseAndDuplicateNeverResends(t *testing.T) {
	var calls atomic.Int32
	helper := terminalRelayHelper{discovery: func(ctx context.Context, d guestpty.Discovery, r terminalrelay.Request) (guestpty.DiscoveryResult, error) {
		calls.Add(1)
		return relayResult(d), nil
	}}
	conn, ctx, done := relayPair(t, helper, nil)
	q := relayRequest(t, strings.Repeat("b", 32))
	relaySend(t, ctx, conn, q)
	_, raw, e := conn.Read(ctx)
	if e != nil {
		t.Fatal(e)
	}
	var out terminalrelay.Response
	if e = json.Unmarshal(raw, &out); e != nil || out.ValidateFor(q) != nil {
		t.Fatal("invalid response", e)
	}
	relaySend(t, ctx, conn, q)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("duplicate did not stop connection")
	}
	if calls.Load() != 1 {
		t.Fatal("duplicate dispatched", calls.Load())
	}
}
func TestTerminalRelayWrongNodeAndChangedIdentityNeverDispatch(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(map[bool]string{false: "node", true: "identity"}[changed], func(t *testing.T) {
			var calls atomic.Int32
			helper := terminalRelayHelper{discovery: func(context.Context, guestpty.Discovery, terminalrelay.Request) (guestpty.DiscoveryResult, error) {
				calls.Add(1)
				return guestpty.DiscoveryResult{}, nil
			}}
			conn, ctx, done := relayPair(t, helper, func() bool { return !changed })
			q := relayRequest(t, strings.Repeat("c", 32))
			if !changed {
				q.Discovery.NodeID = "another-node"
				key, _ := executiongrant.GenerateKey()
				signer, _ := executiongrant.NewSigner(key)
				hash, _ := q.Discovery.SHA256()
				q.Grant, _ = signer.SignPTYDiscovery(hash, q.Discovery.NodeID, q.Discovery.NodeGenerationSHA256, q.Discovery.StartOperationID, time.Now())
			}
			relaySend(t, ctx, conn, q)
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("identity mismatch not stopped")
			}
			if calls.Load() != 0 {
				t.Fatal("mismatch dispatched")
			}
		})
	}
}

// The per-request identity check must not wait for the client lock. Heartbeat
// and lifecycle work (RuntimeCommand, ReconcileLifecycle, ReceiveCommand) hold
// c.mu across helper and control-plane calls; a relay request held behind it past the
// gateway's 8 s call bound closes the browser terminal as an uncertain
// mutation with no reply (the M3 rerun-8 symptom).
func TestTerminalRelayDispatchDoesNotWaitForLifecycleLock(t *testing.T) {
	c := &Client{state: state{NodeID: "node-test"}}
	c.mu.Lock()
	c.publishNodeIDLocked()
	c.mu.Unlock()
	var calls atomic.Int32
	helper := terminalRelayHelper{discovery: func(ctx context.Context, d guestpty.Discovery, r terminalrelay.Request) (guestpty.DiscoveryResult, error) {
		calls.Add(1)
		return relayResult(d), nil
	}}
	conn, ctx, done := relayPair(t, helper, c.terminalRelayCurrent("node-test"))
	// A heartbeat or a long lifecycle step, such as a runtime start, holds the lock.
	c.mu.Lock()
	held := true
	defer func() {
		if held {
			c.mu.Unlock()
		}
	}()
	q := relayRequest(t, strings.Repeat("d", 32))
	relaySend(t, ctx, conn, q)
	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, raw, e := conn.Read(readCtx)
	if e != nil {
		t.Fatal("relay request waited for the lifecycle lock:", e)
	}
	var out terminalrelay.Response
	if e = json.Unmarshal(raw, &out); e != nil || out.ValidateFor(q) != nil || out.Discovery == nil {
		t.Fatal("invalid response", e)
	}
	// A published identity change still stops the next request undispatched.
	c.state.NodeID = "another-node"
	c.publishNodeIDLocked()
	c.mu.Unlock()
	held = false
	next := relayRequest(t, strings.Repeat("e", 32))
	next.Sequence = 2
	relaySend(t, ctx, conn, next)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("identity change not stopped")
	}
	if calls.Load() != 1 {
		t.Fatal("changed identity dispatched", calls.Load())
	}
}
func TestTerminalRelayTwoConcurrentBoundAndDisconnectCancellation(t *testing.T) {
	entered := make(chan struct{}, 3)
	release := make(chan struct{}, 1)
	var active, max atomic.Int32
	helper := terminalRelayHelper{discovery: func(ctx context.Context, d guestpty.Discovery, r terminalrelay.Request) (guestpty.DiscoveryResult, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for {
			old := max.Load()
			if n <= old || max.CompareAndSwap(old, n) {
				break
			}
		}
		entered <- struct{}{}
		select {
		case <-release:
			return relayResult(d), nil
		case <-ctx.Done():
			return guestpty.DiscoveryResult{}, ctx.Err()
		}
	}}
	conn, ctx, done := relayPair(t, helper, nil)
	for i := 1; i <= 2; i++ {
		q := relayRequest(t, fmt.Sprintf("%032x", i))
		q.Sequence = uint64(i)
		relaySend(t, ctx, conn, q)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("parallel dispatch absent")
		}
	}
	third := relayRequest(t, strings.Repeat("f", 32))
	third.Sequence = 3
	relaySend(t, ctx, conn, third)
	release <- struct{}{}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("queued frame never dispatched")
	}
	conn.CloseNow()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("disconnect not canceled")
	}
	if max.Load() != 2 || active.Load() != 0 {
		t.Fatal("helper concurrency/cancellation", max.Load(), active.Load())
	}
}

func TestTerminalRelayMalformedHelperResponseIsGeneric(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		t.Run(map[bool]string{false: "error", true: "hash"}[invalid], func(t *testing.T) {
			helper := terminalRelayHelper{discovery: func(ctx context.Context, d guestpty.Discovery, r terminalrelay.Request) (guestpty.DiscoveryResult, error) {
				if invalid {
					out := relayResult(d)
					out.RequestSHA256 = strings.Repeat("0", 64)
					return out, nil
				}
				return guestpty.DiscoveryResult{}, errors.New("PRIVATE TRANSCRIPT")
			}}
			conn, ctx, _ := relayPair(t, helper, nil)
			q := relayRequest(t, strings.Repeat("a", 32))
			relaySend(t, ctx, conn, q)
			_, raw, e := conn.Read(ctx)
			if e != nil {
				t.Fatal(e)
			}
			var out terminalrelay.Response
			if json.Unmarshal(raw, &out) != nil || out.ValidateFor(q) != nil || out.ErrorCode != "unavailable" || strings.Contains(string(raw), "PRIVATE") {
				t.Fatal("unsafe helper response")
			}
		})
	}
}
func TestTerminalRelayDisabledAndRequiresHelper(t *testing.T) {
	c := &Client{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.RunTerminalRelay(ctx, func() { t.Fatal("disabled worker ran") })
	cfg := Config{TerminalRelay: true}
	if cfg.Validate() == nil {
		t.Fatal("relay admitted without helper")
	}
}

func TestTerminalRelayTLSIdentityAndRedirectRejected(t *testing.T) {
	var target, authenticated atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) > 0 {
			authenticated.Add(1)
		}
		if r.URL.Path != "/v1/nodes/terminal-relay" {
			target.Add(1)
			w.WriteHeader(500)
			return
		}
		http.Redirect(w, r, "/redirect-target", http.StatusFound)
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	pair := server.TLS.Certificates[0]
	key, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	c := &Client{cfg: Config{TerminalRelay: true, HelperSocket: "/tmp/unused-helper.sock", ServerURL: server.URL}, rootPEM: cert, state: state{NodeID: "node-test", CertificatePEM: cert, KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})}}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if e = c.terminalRelayOnce(ctx, relayLink{}); e == nil {
		t.Fatal("redirect accepted")
	}
	if authenticated.Load() != 1 || target.Load() != 0 {
		t.Fatal("mTLS/redirect boundary", authenticated.Load(), target.Load())
	}
	c.rootPEM = []byte("invalid CA")
	if e = c.terminalRelayOnce(ctx, relayLink{}); e == nil {
		t.Fatal("invalid CA accepted")
	}
}

func TestTerminalRelayPTYResultBoundAndPrivateFailure(t *testing.T) {
	for _, bad := range []bool{false, true} {
		t.Run(map[bool]string{false: "valid", true: "invalid"}[bad], func(t *testing.T) {
			base := relayRequest(t, strings.Repeat("1", 32))
			d := base.Discovery
			q := guestpty.Request{Version: 1, Op: "inspect", Identity: guestpty.Identity{SessionID: strings.Repeat("7", 32), OpenID: strings.Repeat("8", 32), ProjectID: d.ProjectID, MachineID: d.MachineID, AssignmentID: d.AssignmentID, StartOperationID: d.StartOperationID, StartCommandSHA256: d.StartCommandSHA256, NodeID: d.NodeID, NodeGenerationSHA256: d.NodeGenerationSHA256, MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: strings.Repeat("9", 32)}}
			hash, e := q.SHA256()
			if e != nil {
				t.Fatal(e)
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			grant, e := signer.SignPTY(hash, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, q.Identity.SessionID, time.Now())
			if e != nil {
				t.Fatal(e)
			}
			req := terminalrelay.Request{Sequence: 1, Version: 1, ID: base.ID, PTY: &q, Grant: grant}
			helper := terminalRelayHelper{pty: func(ctx context.Context, q guestpty.Request, r terminalrelay.Request) (guestpty.Result, error) {
				out := guestpty.Result{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: hash, Status: "running", Rows: 24, Cols: 80, NextSequence: 1}
				if bad {
					out.Data = []byte("PRIVATE TRANSCRIPT")
				}
				return out, nil
			}}
			conn, ctx, _ := relayPair(t, helper, nil)
			relaySend(t, ctx, conn, req)
			_, raw, e := conn.Read(ctx)
			if e != nil {
				t.Fatal(e)
			}
			var out terminalrelay.Response
			if json.Unmarshal(raw, &out) != nil || out.ValidateFor(req) != nil {
				t.Fatal("unbound PTY response")
			}
			if bad && (out.ErrorCode != "unknown" || strings.Contains(string(raw), "PRIVATE") || out.PTY != nil) {
				t.Fatal("private malformed PTY escaped")
			}
			if !bad && out.PTY == nil {
				t.Fatal("valid PTY not forwarded")
			}
		})
	}
}

func TestTerminalRelaySequenceGapAndZeroDenied(t *testing.T) {
	for _, seq := range []uint64{0, 2, ^uint64(0)} {
		t.Run(fmt.Sprint(seq), func(t *testing.T) {
			var calls atomic.Int32
			helper := terminalRelayHelper{discovery: func(ctx context.Context, d guestpty.Discovery, r terminalrelay.Request) (guestpty.DiscoveryResult, error) {
				calls.Add(1)
				return relayResult(d), nil
			}}
			conn, ctx, done := relayPair(t, helper, nil)
			q := relayRequest(t, strings.Repeat("a", 32))
			q.Sequence = seq
			relaySend(t, ctx, conn, q)
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("sequence mismatch accepted")
			}
			if calls.Load() != 0 {
				t.Fatal("sequence mismatch dispatched")
			}
		})
	}
}
func TestTerminalRelaySequenceContinuesBeyondOldCorrelationCap(t *testing.T) {
	helper := terminalRelayHelper{discovery: func(ctx context.Context, d guestpty.Discovery, r terminalrelay.Request) (guestpty.DiscoveryResult, error) {
		return relayResult(d), nil
	}}
	conn, ctx, _ := relayPair(t, helper, nil)
	q := relayRequest(t, strings.Repeat("a", 32))
	for i := uint64(1); i <= 4100; i++ {
		q.Sequence = i
		q.ID = fmt.Sprintf("%032x", i)
		relaySend(t, ctx, conn, q)
		_, raw, e := conn.Read(ctx)
		if e != nil {
			t.Fatal("bounded sequence stream terminated", i, e)
		}
		var out terminalrelay.Response
		if json.Unmarshal(raw, &out) != nil || out.ValidateFor(q) != nil {
			t.Fatal("response mismatch", i)
		}
	}
}
