//go:build integration

package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/terminalrelay"
	"github.com/coder/websocket"
)

// fairNode answers terminal relay requests like the node agent: read in
// order, at most two running at once. It records the most requests running at
// once, in all and per project.
type fairNode struct {
	mu                  sync.Mutex
	running, maxRunning map[string]int
	total, maxTotal     int
}

func (n *fairNode) serve(ctx context.Context, c *websocket.Conn) {
	slots := make(chan struct{}, 2)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		q, e := terminalrelay.ReadRequest(ctx, c)
		if e != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		project := ""
		if q.PTY != nil {
			project = q.PTY.Identity.ProjectID
		} else {
			project = q.Discovery.ProjectID
		}
		n.mu.Lock()
		n.running[project]++
		n.total++
		n.maxRunning[project] = max(n.maxRunning[project], n.running[project])
		n.maxTotal = max(n.maxTotal, n.total)
		n.mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Millisecond)
			r := terminalrelay.Response{Version: 1, ID: q.ID}
			if q.Discovery != nil {
				hash, _ := q.Discovery.SHA256()
				r.Discovery = &guestpty.DiscoveryResult{Version: 1, RequestSHA256: hash, AgentEpoch: strings.Repeat("e", 32), Capability: guestpty.Capability}
			} else {
				hash, _ := q.PTY.SHA256()
				r.PTY = &guestpty.Result{Version: 1, SessionID: q.PTY.Identity.SessionID, AgentEpoch: q.PTY.Identity.AgentEpoch, RequestSHA256: hash, Status: "running", Rows: 24, Cols: 80}
				if q.PTY.Op == "open" {
					r.PTY.WriterLease, r.PTY.NextSequence = strings.Repeat("f", 32), 1
				}
				if q.PTY.Op == "read" {
					r.PTY.Data = []byte("out")
					r.PTY.NextOffset = q.PTY.Cursor + 3
				}
			}
			n.mu.Lock()
			n.running[project]--
			n.total--
			n.mu.Unlock()
			<-slots
			terminalrelay.WriteResponse(ctx, c, r)
		}()
	}
}

func fairKey(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		t.Fatal(e)
	}
	return hex.EncodeToString(b[:])
}

// BRW-81 through the real gateway: project A keeps three terminals on one
// node in tight read loops while another user's project B opens a terminal on
// the same node and keeps reading. No stream of either project closes, and
// the node never runs more than one request per project at once.
func TestTerminalGatewayBusyProjectDoesNotCloseAnotherProjectsTerminal(t *testing.T) {
	f, machineA, b := terminalRunningFixture(t)
	if b.ProjectShare() != 1 {
		t.Fatal("default project share", b.ProjectShare())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s := f.handler.machines
	admin, e := f.service.Authenticate(ctx, f.token)
	if e != nil {
		t.Fatal(e)
	}
	// Another user's project with a running machine on the same node.
	const password = "long fair share password"
	userB, e := f.service.Provision(ctx, f.token, fairKey(t), "user.create", auth.ProvisionSpec{Email: "fair-b@example.test"}, password)
	if e != nil {
		t.Fatal(e)
	}
	projectB, e := f.service.Provision(ctx, f.token, fairKey(t), "project.create", auth.ProvisionSpec{Name: "Fair B", OwnerID: userB.UserID}, "")
	if e != nil {
		t.Fatal(e)
	}
	loginB, e := f.service.Login(ctx, "fair-b@example.test", password)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.ConfigureCapacity(ctx, admin.User.ID, "node-a", machines.Capacity{VCPUs: 8, MemoryMiB: 4096, DiskMiB: 8192}); e != nil {
		t.Fatal(e)
	}
	if e = s.ConfigureQuota(ctx, admin.User.ID, projectB.ProjectID, machines.Quota{Pool: "lab", Machines: 4, VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	var template string
	if e = f.db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, machineA).Scan(&template); e != nil {
		t.Fatal(e)
	}
	mB, _, e := s.Create(ctx, userB.UserID, projectB.ProjectID, "fair-b-machine", template)
	if e != nil {
		t.Fatal(e)
	}
	// The node's active certificate (terminalRunningFixture registered it;
	// a node holds one active certificate).
	var der []byte
	if e = f.db.QueryRowContext(ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	command, e := s.NextCommand(ctx, cert)
	if e != nil || command == nil {
		t.Fatal("start command for project B", e)
	}
	if _, e = s.AckCommand(ctx, cert, command.OperationID, command.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.ObserveRuntime(ctx, cert, terminalRuntimeReport(*command, "running", true)); e != nil {
		t.Fatal(e)
	}

	node := &fairNode{running: map[string]int{}, maxRunning: map[string]int{}}
	nodeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
		if e != nil {
			return
		}
		b.ServeNode(r.Context(), "node-a", c, func(context.Context) error { return nil })
	}))
	defer nodeServer.Close()
	nodeConn, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(nodeServer.URL, "http"), &websocket.DialOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
	if e != nil {
		t.Fatal(e)
	}
	nodeDone := make(chan struct{})
	go func() { defer close(nodeDone); node.serve(ctx, nodeConn) }()
	defer func() { nodeConn.CloseNow(); cancel(); <-nodeDone }()
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		if live, _ := b.Live("node-a"); live {
			break
		}
		if time.Now().After(end) {
			t.Fatal("node not connected")
		}
	}

	// attach creates a terminal, issues a control ticket, attaches and reads
	// the open answer.
	attach := func(project, machine, token, key string) *websocket.Conn {
		base := "/v1/projects/" + project + "/machines/" + machine + "/terminals"
		var created struct {
			Terminal machines.TerminalSession `json:"terminal"`
		}
		terminalPOST(t, f, base, token, `{"key":"`+key+`","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":120000}}`, 202, &created)
		path := base + "/" + created.Terminal.ID
		var ticket struct {
			Ticket string `json:"ticket"`
		}
		terminalPOST(t, f, path+"/tickets", token, `{"mode":"control"}`, 201, &ticket)
		c := terminalBrowser(t, f, path, token, ticket.Ticket)
		var opened guestpty.Result
		if e := terminalRead(ctx, c, &opened); e != nil || opened.Status != "running" {
			t.Fatal("open", project == projectB.ProjectID, e)
		}
		return c
	}
	// drive reads until span ends; a failed read is the stream's close.
	drive := func(span context.Context, c *websocket.Conn, pause time.Duration) (int, error) {
		calls, cursor := 0, uint64(0)
		for span.Err() == nil {
			if e := terminalWrite(ctx, c, terminalFrame{Op: "read", Cursor: cursor, MaxBytes: 128}); e != nil {
				return calls, e
			}
			var r guestpty.Result
			if e := terminalRead(ctx, c, &r); e != nil {
				return calls, e
			}
			calls, cursor = calls+1, r.NextOffset
			time.Sleep(pause)
		}
		return calls, nil
	}
	busy := []*websocket.Conn{}
	for i := range 3 {
		busy = append(busy, attach(f.project, machineA, f.token, "busy-"+string(rune('a'+i))))
	}
	span, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	var wg sync.WaitGroup
	var aCalls atomic.Int32
	var aClosed atomic.Value
	for _, c := range busy {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, e := drive(span, c, 0)
			aCalls.Add(int32(n))
			if e != nil {
				aClosed.Store(e)
			}
		}()
	}
	// Project B opens its terminal while A's loops run, then keeps reading.
	time.Sleep(200 * time.Millisecond)
	observer := attach(projectB.ProjectID, mB.ID, loginB.SessionToken, "observer")
	bCalls, e := drive(span, observer, 20*time.Millisecond)
	wg.Wait()
	if e != nil {
		t.Fatal("project B's terminal closed", websocket.CloseStatus(e), e)
	}
	if v := aClosed.Load(); v != nil {
		e := v.(error)
		var ce websocket.CloseError
		errors.As(e, &ce)
		t.Fatal("project A's own terminal closed", ce.Code, ce.Reason, e)
	}
	node.mu.Lock()
	maxTotal, maxA, maxB := node.maxTotal, node.maxRunning[f.project], node.maxRunning[projectB.ProjectID]
	node.mu.Unlock()
	if bCalls < 20 || aCalls.Load() < 100 || maxTotal > 2 || maxA != 1 || maxB != 1 {
		t.Fatal("calls and node shares", bCalls, aCalls.Load(), maxTotal, maxA, maxB)
	}
}

// The gateway gives the terminal relay the configured stream project share.
func TestTerminalRelayTakesTheStreamProjectShare(t *testing.T) {
	db, ctx := httpDatabase(t)
	svc := auth.NewService(db)
	ca, caKey, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := nodepki.LoadIssuer(ca, caKey)
	if e != nil {
		t.Fatal(e)
	}
	for percent, share := range map[int]int{100: 2, 50: 1} {
		relayCtx, stop := context.WithCancel(ctx)
		broker := terminalrelay.New(relayCtx)
		cfg := config.Config{Listen: "127.0.0.1:443", ExternalOrigin: authzOrigin, DatabaseURLFile: "/test/database-url", TLSCertFile: "/test/tls.crt", TLSKeyFile: "/test/tls.key", ExecutionSigningKeyFile: "/test/execution-signing.key", NodeCACertFile: "/test/node-ca.crt", NodeCAKeyFile: "/test/node-ca.key", PublicationBackendID: "matrix", PublicationBackendSHA256: strings.Repeat("b", 64), PublicationBackendScope: "local",
			Streams: &config.StreamSharesConfig{UserPercent: 25, ProjectPercent: percent}}
		if _, e = NewWithTerminalRelay(svc, cfg, enrollment.NewStore(db, issuer), machines.NewStore(db), broker, relayCtx); e != nil {
			t.Fatal(e)
		}
		if got := broker.ProjectShare(); got != share {
			t.Fatal(percent, got)
		}
		stop()
		broker.Close()
	}
}
