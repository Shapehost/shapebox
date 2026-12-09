//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/guestfile"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

// relayActiveCert returns the node's active certificate.
func relayActiveCert(t *testing.T, f *eventFixture) *x509.Certificate {
	t.Helper()
	var der []byte
	if e := f.db.QueryRowContext(f.ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return cert
}

// relayRotate applies the control plane's rotation transition (enrollment
// Store.Rotate): the presented certificate moves into the five-minute overlap
// and a new certificate becomes active.
func relayRotate(t *testing.T, f *eventFixture, old *x509.Certificate) *x509.Certificate {
	t.Helper()
	sum := sha256.Sum256(old.Raw)
	if _, e := f.db.ExecContext(f.ctx, `UPDATE node_certificates SET status='overlap',overlap_until=LEAST(not_after,clock_timestamp()+interval '5 minutes') WHERE fingerprint=$1 AND status='active'`, sum[:]); e != nil {
		t.Fatal(e)
	}
	return terminalNodeCert(t, f.db, f.ctx, "node-a")
}

// relayAcknowledge applies Store.AcknowledgeRotation: the old certificate is
// retired and permanently refused.
func relayAcknowledge(t *testing.T, f *eventFixture, old *x509.Certificate) {
	t.Helper()
	sum := sha256.Sum256(old.Raw)
	if _, e := f.db.ExecContext(f.ctx, `UPDATE node_certificates SET status='retired',overlap_until=NULL WHERE fingerprint=$1`, sum[:]); e != nil {
		t.Fatal(e)
	}
}

// relayRefused checks the authoritative identity check and the relay refusal
// snapshot for one certificate.
func relayRefused(t *testing.T, f *eventFixture, s *machines.Store, cert *x509.Certificate) bool {
	t.Helper()
	_, e := s.ValidateTerminalNode(f.ctx, cert)
	n := &nodeRevocations{load: s.RefusedNodeCertificates}
	if x := n.refresh(f.ctx); x != nil {
		t.Fatal(x)
	}
	if (e != nil) != n.contains(cert) {
		t.Fatal("identity check and refusal snapshot disagree", e, n.contains(cert))
	}
	return e != nil
}

// relayNodeServer accepts node relay connections and authenticates each by the
// certificate registered for its path, revalidating it every five seconds with
// the real store check (as the TLS endpoint does).
type relayNodeServer struct {
	*httptest.Server
	mu     sync.Mutex
	leaves map[string]*x509.Certificate
}

func newRelayNodeServer(t *testing.T, protocol string, s *machines.Store, serve func(context.Context, *x509.Certificate, *websocket.Conn, func(context.Context) error)) *relayNodeServer {
	n := &relayNodeServer{leaves: map[string]*x509.Certificate{}}
	n.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		leaf := n.leaves[r.URL.Path]
		n.mu.Unlock()
		if leaf == nil {
			w.WriteHeader(404)
			return
		}
		if _, e := s.ValidateTerminalNode(r.Context(), leaf); e != nil {
			w.WriteHeader(401)
			return
		}
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol}})
		if e != nil {
			return
		}
		serve(r.Context(), leaf, c, func(ctx context.Context) error {
			_, e := s.ValidateTerminalNode(ctx, leaf)
			return e
		})
	}))
	t.Cleanup(n.Close)
	return n
}
func (n *relayNodeServer) dial(t *testing.T, ctx context.Context, name string, leaf *x509.Certificate, protocol string) *websocket.Conn {
	t.Helper()
	n.mu.Lock()
	n.leaves["/"+name] = leaf
	n.mu.Unlock()
	c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(n.URL, "http")+"/"+name, &websocket.DialOptions{Subprotocols: []string{protocol}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c
}

type relayAnswer struct {
	status     int
	code       string
	retryAfter string
	body       []byte
	elapsed    time.Duration
}

func relayPOST(f *eventFixture, path, body string) relayAnswer {
	start := time.Now()
	r, _ := http.NewRequest(http.MethodPost, f.server.URL+path, strings.NewReader(body))
	r.Header.Set("Origin", f.server.URL)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", auth.CSRF(f.token))
	r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
	resp, e := http.DefaultClient.Do(r)
	if e != nil {
		return relayAnswer{status: -1, elapsed: time.Since(start)}
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	b.ReadFrom(resp.Body)
	var v struct {
		Error string `json:"error"`
	}
	json.Unmarshal(b.Bytes(), &v)
	return relayAnswer{resp.StatusCode, v.Error, resp.Header.Get("Retry-After"), b.Bytes(), time.Since(start)}
}

func relayWait(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// fileStreamNode answers discovery and control requests like the node agent.
// While hold is set, it reports a discovery request on held and answers it
// only when release is closed.
type fileStreamNode struct {
	conn       *websocket.Conn
	operations atomic.Int32
	hold       atomic.Bool
	held       chan struct{}
	release    chan struct{}
}

func runFileStreamNode(ctx context.Context, conn *websocket.Conn) *fileStreamNode {
	n := &fileStreamNode{conn: conn, held: make(chan struct{}, 1), release: make(chan struct{})}
	go func() {
		for {
			var q filestreamrelay.Request
			if filestreamrelay.ReadJSON(ctx, conn, &q) != nil {
				return
			}
			go func(q filestreamrelay.Request) {
				_, hash, _ := q.Binding()
				reply := filestreamrelay.Response{ID: q.ID, RequestSHA256: hash, OK: true}
				switch {
				case q.Discovery != nil:
					if n.hold.Swap(false) {
						n.held <- struct{}{}
						select {
						case <-n.release:
						case <-ctx.Done():
							return
						}
					}
					d := *q.Discovery
					h, _ := d.SHA256()
					reply.Discovery = &fs.DiscoveryResult{Version: 2, Discovery: d, RequestSHA256: h, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32)}
				case q.Operation != nil:
					n.operations.Add(1)
					c := q.Operation.Command
					h, _ := c.SHA256()
					d := fs.Descriptor{Version: 2, TransferID: c.TransferID, CommandSHA256: h, Size: c.Size, ContentSHA256: c.ContentSHA256}
					reply.Status = &fs.Status{Command: c, State: "reserved", Descriptor: &d}
				}
				filestreamrelay.WriteJSON(ctx, conn, reply)
			}(q)
		}
	}()
	return n
}

// M3 rerun 3: the node rotated its certificate while a browser download's
// prepare waited on the file-stream relay; the control plane held it for 15 s
// and answered 503. With make-before-break the in-flight prepare completes on
// the draining connection. An abrupt drop fails the waiter at once with a
// typed retryable answer, and the same prepare succeeds after the redial. The
// retired and revoked certificates stay refused.
func TestFileStreamPrepareAcrossRelayRotation(t *testing.T) {
	f, machine, _ := terminalRunningFixture(t)
	s := f.handler.machines
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	broker := filestreamrelay.New(ctx)
	f.handler.fileStreamBroker = broker
	f.handler.fileStreamContext = ctx
	f.handler.fileStreamSlots = streamlimit.New(fileStreamCapacity, streamlimit.DefaultShares())
	nodes := newRelayNodeServer(t, filestreamrelay.ControlProtocol, s, func(ctx context.Context, leaf *x509.Certificate, c *websocket.Conn, validate func(context.Context) error) {
		broker.ServeNode(ctx, "node-a", leaf, c, validate)
	})
	live := func(want bool, draining int) func() bool {
		return func() bool { l, d := broker.Live("node-a"); return l == want && d == draining }
	}
	oldCert := relayActiveCert(t, f)
	old := runFileStreamNode(ctx, nodes.dial(t, ctx, "old", oldCert, filestreamrelay.ControlProtocol))
	relayWait(t, 3*time.Second, "old relay", live(true, 0))

	base := "/v1/projects/" + f.project + "/machines/" + machine + "/file-transfers"
	transfer := func(key string) string {
		var created struct {
			Transfer machines.FileTransfer `json:"transfer"`
		}
		data := []byte("rotation " + key)
		body, _ := json.Marshal(map[string]any{"key": key, "action": "put", "name": key + ".txt", "size": len(data), "content_sha256": guestfile.ContentHash(data)})
		terminalPOST(t, f, base, f.token, string(body), 202, &created)
		return base + "/" + created.Transfer.ID
	}

	// 1. Rotation while a prepare waits on the old connection.
	first := transfer("rotation-in-flight")
	old.hold.Store(true)
	answered := make(chan relayAnswer, 1)
	go func() { answered <- relayPOST(f, first+"/prepare", `{}`) }()
	<-old.held
	newCert := relayRotate(t, f, oldCert)
	if relayRefused(t, f, s, oldCert) || relayRefused(t, f, s, newCert) {
		t.Fatal("both certificates must be accepted during the rotation overlap")
	}
	successor := runFileStreamNode(ctx, nodes.dial(t, ctx, "new", newCert, filestreamrelay.ControlProtocol))
	relayWait(t, 3*time.Second, "successor registered before break", live(true, 1))
	close(old.release)
	a := <-answered
	if a.status != 200 || a.elapsed > 5*time.Second {
		t.Fatalf("in-flight prepare across rotation: %d %s after %s", a.status, a.code, a.elapsed)
	}
	var prepared machines.FileTransfer
	if json.Unmarshal(a.body, &prepared) != nil || prepared.Phase != "allocated" || prepared.Descriptor == nil {
		t.Fatal("prepare result", string(a.body))
	}
	if successor.operations.Load() == 0 || old.operations.Load() != 0 {
		t.Fatal("follow-up control requests did not move to the successor", successor.operations.Load(), old.operations.Load())
	}

	// One unfinished transfer per machine: settle the first in the database.
	if _, e := f.db.ExecContext(f.ctx, `UPDATE file_transfers SET body=jsonb_set(body,'{phase}','"canceled"') WHERE id=$1`, prepared.ID); e != nil {
		t.Fatal(e)
	}

	// 2. An abrupt drop fails the waiting prepare at once with the typed,
	// retryable answer instead of holding it to the 15 s request deadline.
	second := transfer("abrupt-drop")
	successor.hold.Store(true)
	go func() { answered <- relayPOST(f, second+"/prepare", `{}`) }()
	<-successor.held
	dropped := time.Now()
	successor.conn.CloseNow()
	a = <-answered
	if a.status != 503 || a.code != noderelay.Code || a.retryAfter != noderelay.RetryAfterSeconds || time.Since(dropped) > 3*time.Second {
		t.Fatalf("dropped relay: %d %q Retry-After %q after %s", a.status, a.code, a.retryAfter, time.Since(dropped))
	}
	// Before the node redials, the same prepare keeps the typed answer.
	if a = relayPOST(f, second+"/prepare", `{}`); a.status != 503 || a.code != noderelay.Code {
		t.Fatalf("retry before redial: %d %q", a.status, a.code)
	}
	runFileStreamNode(ctx, nodes.dial(t, ctx, "redial", newCert, filestreamrelay.ControlProtocol))
	relayWait(t, 3*time.Second, "redial", func() bool { l, _ := broker.Live("node-a"); return l })
	if a = relayPOST(f, second+"/prepare", `{}`); a.status != 200 {
		t.Fatalf("retry of the same prepare after redial: %d %q", a.status, a.code)
	}

	// 3. Acknowledgement retires the old certificate: the draining connection
	// is closed by its periodic identity check, and the certificate is refused.
	relayAcknowledge(t, f, oldCert)
	if !relayRefused(t, f, s, oldCert) || relayRefused(t, f, s, newCert) {
		t.Fatal("retired certificate accepted or new certificate refused")
	}
	relayWait(t, 8*time.Second, "retired connection closed", live(true, 0))
	nodes.mu.Lock()
	nodes.leaves["/retired"] = oldCert
	nodes.mu.Unlock()
	if _, resp, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(nodes.URL, "http")+"/retired", &websocket.DialOptions{Subprotocols: []string{filestreamrelay.ControlProtocol}}); e == nil || resp == nil || resp.StatusCode != 401 {
		t.Fatal("retired certificate opened a relay")
	}

	// 4. Revocation refuses the current certificate and closes its relay.
	if _, e := f.db.ExecContext(f.ctx, `UPDATE nodes SET revoked_at=clock_timestamp() WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if !relayRefused(t, f, s, newCert) {
		t.Fatal("revoked certificate accepted")
	}
	relayWait(t, 8*time.Second, "revoked connection closed", live(false, 0))
}

// terminalNode answers terminal relay requests like the node agent; while hold
// is set it reports the next request on held and answers on release.
type terminalNode struct {
	conn      *websocket.Conn
	exchanges atomic.Int32
	hold      atomic.Bool
	held      chan string
	release   chan struct{}
}

func runTerminalNode(ctx context.Context, conn *websocket.Conn) *terminalNode {
	n := &terminalNode{conn: conn, held: make(chan string, 1), release: make(chan struct{})}
	go func() {
		for {
			q, e := terminalrelay.ReadRequest(ctx, conn)
			if e != nil {
				return
			}
			go func(q terminalrelay.Request) {
				n.exchanges.Add(1)
				if n.hold.Swap(false) {
					op := "discovery"
					if q.PTY != nil {
						op = q.PTY.Op
					}
					n.held <- op
					select {
					case <-n.release:
					case <-ctx.Done():
						return
					}
				}
				r := terminalrelay.Response{Version: 1, ID: q.ID}
				if q.Discovery != nil {
					hash, _ := q.Discovery.SHA256()
					r.Discovery = &guestpty.DiscoveryResult{Version: 1, RequestSHA256: hash, AgentEpoch: strings.Repeat("e", 32), Capability: guestpty.Capability}
				} else {
					hash, _ := q.PTY.SHA256()
					r.PTY = &guestpty.Result{Version: 1, SessionID: q.PTY.Identity.SessionID, AgentEpoch: q.PTY.Identity.AgentEpoch, RequestSHA256: hash, Status: "running", Rows: 24, Cols: 80}
					if q.PTY.Op == "open" {
						r.PTY.WriterLease = strings.Repeat("f", 32)
						r.PTY.NextSequence = 1
					}
					if q.PTY.Op == "read" {
						r.PTY.Data = []byte("out")
						r.PTY.NextOffset = q.PTY.Cursor + uint64(len(r.PTY.Data))
					}
				}
				terminalrelay.WriteResponse(ctx, conn, r)
			}(q)
		}
	}()
	return n
}

// An attached terminal keeps working across the node's certificate rotation:
// the PTY request in flight completes on the draining connection, later
// requests use the successor, and the session never becomes uncertain. A
// ticket's discovery on a dropped connection fails fast with the typed answer.
func TestTerminalSessionAcrossRelayRotation(t *testing.T) {
	f, machine, b := terminalRunningFixture(t)
	s := f.handler.machines
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	nodes := newRelayNodeServer(t, terminalrelay.Subprotocol, s, func(ctx context.Context, _ *x509.Certificate, c *websocket.Conn, validate func(context.Context) error) {
		b.ServeNode(ctx, "node-a", c, validate)
	})
	live := func(want bool, draining int) func() bool {
		return func() bool { l, d := b.Live("node-a"); return l == want && d == draining }
	}
	oldCert := relayActiveCert(t, f)
	old := runTerminalNode(ctx, nodes.dial(t, ctx, "old", oldCert, terminalrelay.Subprotocol))
	relayWait(t, 3*time.Second, "old relay", live(true, 0))
	base := "/v1/projects/" + f.project + "/machines/" + machine + "/terminals"
	var created struct {
		Terminal machines.TerminalSession `json:"terminal"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"rotation","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":120000}}`, 202, &created)
	path := base + "/" + created.Terminal.ID
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	terminalPOST(t, f, path+"/tickets", f.token, `{"mode":"control"}`, 201, &ticket)
	browser := terminalBrowser(t, f, path, f.token, ticket.Ticket)
	var result guestpty.Result
	if e := terminalRead(ctx, browser, &result); e != nil || result.Status != "running" {
		t.Fatal("open", e)
	}
	read := func(cursor uint64) {
		t.Helper()
		if e := terminalWrite(ctx, browser, terminalFrame{Op: "read", Cursor: cursor, MaxBytes: 128}); e != nil {
			t.Fatal(e)
		}
	}
	read(0)
	if e := terminalRead(ctx, browser, &result); e != nil || string(result.Data) != "out" {
		t.Fatal("read before rotation", e)
	}

	old.hold.Store(true)
	read(3)
	if op := <-old.held; op != "read" {
		t.Fatal("held", op)
	}
	newCert := relayRotate(t, f, oldCert)
	successor := runTerminalNode(ctx, nodes.dial(t, ctx, "new", newCert, terminalrelay.Subprotocol))
	relayWait(t, 3*time.Second, "successor registered before break", live(true, 1))
	close(old.release)
	if e := terminalRead(ctx, browser, &result); e != nil || result.Status != "running" || string(result.Data) != "out" {
		t.Fatal("in-flight read across rotation", e, result.Status)
	}
	before := successor.exchanges.Load()
	read(6)
	if e := terminalRead(ctx, browser, &result); e != nil || result.Status != "running" || successor.exchanges.Load() == before {
		t.Fatal("read after rotation did not use the successor", e)
	}

	relayAcknowledge(t, f, oldCert)
	relayWait(t, 8*time.Second, "retired connection closed", live(true, 0))
	read(9)
	if e := terminalRead(ctx, browser, &result); e != nil || result.Status != "running" {
		t.Fatal("session lost after acknowledgement", e)
	}
	rec, e := s.GetTerminal(ctx, mustPrincipal(t, f), f.project, machine, created.Terminal.ID)
	if e != nil || rec.Phase == "uncertain" {
		t.Fatal("rotation made the terminal uncertain", e, rec.Phase)
	}
	browser.CloseNow()

	// A new terminal's ticket needs discovery. Its connection drops while the
	// discovery waits: typed answer at once, then success after the redial.
	var other struct {
		Terminal machines.TerminalSession `json:"terminal"`
	}
	terminalPOST(t, f, base, f.token, `{"key":"rotation-ticket","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":120000}}`, 202, &other)
	successor.hold.Store(true)
	answered := make(chan relayAnswer, 1)
	go func() { answered <- relayPOST(f, base+"/"+other.Terminal.ID+"/tickets", `{"mode":"control"}`) }()
	<-successor.held
	dropped := time.Now()
	successor.conn.CloseNow()
	a := <-answered
	if a.status != 503 || a.code != noderelay.Code || a.retryAfter != "1" || time.Since(dropped) > 3*time.Second {
		t.Fatalf("ticket on dropped relay: %d %q after %s", a.status, a.code, time.Since(dropped))
	}
	runTerminalNode(ctx, nodes.dial(t, ctx, "redial", newCert, terminalrelay.Subprotocol))
	relayWait(t, 3*time.Second, "redial", live(true, 0))
	terminalPOST(t, f, base+"/"+other.Terminal.ID+"/tickets", f.token, `{"mode":"control"}`, 201, nil)
}

func mustPrincipal(t *testing.T, f *eventFixture) auth.Principal {
	t.Helper()
	p, e := f.service.Authenticate(f.ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	return p
}

// A node that never acknowledges its rotation gains nothing: when the
// overlap ends (status still 'overlap', no retirement), the old certificate's
// draining connection is closed by its periodic identity check and the
// certificate can open no new relay. Delaying the acknowledgement therefore
// never extends a certificate beyond the overlap.
func TestDrainingRelayClosesWhenOverlapEndsWithoutAcknowledgement(t *testing.T) {
	f, _, _ := terminalRunningFixture(t)
	s := f.handler.machines
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	broker := filestreamrelay.New(ctx)
	nodes := newRelayNodeServer(t, filestreamrelay.ControlProtocol, s, func(ctx context.Context, leaf *x509.Certificate, c *websocket.Conn, validate func(context.Context) error) {
		broker.ServeNode(ctx, "node-a", leaf, c, validate)
	})
	live := func(want bool, draining int) func() bool {
		return func() bool { l, d := broker.Live("node-a"); return l == want && d == draining }
	}
	oldCert := relayActiveCert(t, f)
	runFileStreamNode(ctx, nodes.dial(t, ctx, "old", oldCert, filestreamrelay.ControlProtocol))
	relayWait(t, 3*time.Second, "old relay", live(true, 0))
	newCert := relayRotate(t, f, oldCert)
	runFileStreamNode(ctx, nodes.dial(t, ctx, "new", newCert, filestreamrelay.ControlProtocol))
	relayWait(t, 3*time.Second, "successor registered", live(true, 1))

	sum := sha256.Sum256(oldCert.Raw)
	if _, e := f.db.ExecContext(f.ctx, `UPDATE node_certificates SET overlap_until=clock_timestamp()-interval '1 second' WHERE fingerprint=$1 AND status='overlap'`, sum[:]); e != nil {
		t.Fatal(e)
	}
	if !relayRefused(t, f, s, oldCert) || relayRefused(t, f, s, newCert) {
		t.Fatal("overlap-ended certificate accepted or new certificate refused")
	}
	relayWait(t, 8*time.Second, "overlap-ended draining connection closed", live(true, 0))
	nodes.mu.Lock()
	nodes.leaves["/expired"] = oldCert
	nodes.mu.Unlock()
	if _, resp, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(nodes.URL, "http")+"/expired", &websocket.DialOptions{Subprotocols: []string{filestreamrelay.ControlProtocol}}); e == nil || resp == nil || resp.StatusCode != 401 {
		t.Fatal("overlap-ended certificate opened a relay")
	}
}
