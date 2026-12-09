package nodeclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

// BRW-81 end to end: the control plane's terminal relay broker, with its
// default project share, in front of this node's real terminal relay session
// (two requests at a time, read in order). Project A drives several terminal
// streams in tight read loops, or its guest stalls every answer; project B's
// stream opens and keeps reading, and its calls never fail nor wait behind A.

type fairGuest struct {
	stall               map[string]time.Duration
	mu                  sync.Mutex
	running, maxRunning map[string]int
	total, maxTotal     int
}

func (g *fairGuest) pty(ctx context.Context, q guestpty.Request, _ terminalrelay.Request) (guestpty.Result, error) {
	project := q.Identity.ProjectID
	g.mu.Lock()
	g.running[project]++
	g.total++
	g.maxRunning[project] = max(g.maxRunning[project], g.running[project])
	g.maxTotal = max(g.maxTotal, g.total)
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.running[project]--
		g.total--
		g.mu.Unlock()
	}()
	select {
	case <-time.After(g.stall[project]):
	case <-ctx.Done():
		return guestpty.Result{}, ctx.Err()
	}
	h, _ := q.SHA256()
	out := guestpty.Result{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: h, Status: "running", Rows: 24, Cols: 80}
	if q.Op == "open" {
		out.WriterLease, out.NextSequence = strings.Repeat("9", 32), 1
	}
	if q.Op == "read" {
		out.Data = []byte("out")
		out.NextOffset = q.Cursor + 3
	}
	return out, nil
}

func (g *fairGuest) maxima() (int, map[string]int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	m := map[string]int{}
	for k, v := range g.maxRunning {
		m[k] = v
	}
	return g.maxTotal, m
}

// fairCall is one PTY call of a terminal session of project.
type fairCaller struct {
	t      *testing.T
	b      *terminalrelay.Broker
	signer *executiongrant.Signer
}

func (f fairCaller) call(ctx context.Context, project, session, op string, cursor uint64) (guestpty.Result, error) {
	f.t.Helper()
	q := guestpty.Request{Version: 1, Op: op, Identity: guestpty.Identity{SessionID: session, OpenID: strings.Repeat("8", 32), ProjectID: project, MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "node-test", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: strings.Repeat("7", 32)}}
	if op == "open" {
		q.Open = &guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 600000}
	} else {
		q.Cursor, q.MaxBytes = cursor, 4096
	}
	h, e := q.SHA256()
	if e != nil {
		f.t.Error("invalid fixture request", e)
		return guestpty.Result{}, e
	}
	g, e := f.signer.SignPTY(h, "node-test", q.Identity.NodeGenerationSHA256, q.Identity.StartOperationID, session, time.Now())
	if e != nil {
		f.t.Error(e)
		return guestpty.Result{}, e
	}
	r, e := f.b.Call(ctx, "node-test", terminalrelay.Request{Version: 1, PTY: &q, Grant: g})
	if e != nil {
		return guestpty.Result{}, e
	}
	return *r.PTY, nil
}

func fairRelay(t *testing.T, guest *fairGuest) (fairCaller, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	b := terminalrelay.New(ctx)
	t.Cleanup(b.Close)
	if b.ProjectShare() != 1 {
		t.Fatal("default project share", b.ProjectShare())
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
		if e != nil {
			return
		}
		b.ServeNode(r.Context(), "node-test", c, func(context.Context) error { return nil })
	}))
	t.Cleanup(server.Close)
	conn, _, e := websocket.Dial(ctx, server.URL, &websocket.DialOptions{Subprotocols: []string{terminalrelay.Subprotocol}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { conn.CloseNow() })
	go terminalRelaySession(ctx, conn, "node-test", terminalRelayHelper{pty: guest.pty}, nil)
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		if live, _ := b.Live("node-test"); live {
			break
		}
		if time.Now().After(end) {
			t.Fatal("node not connected")
		}
	}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	return fairCaller{t: t, b: b, signer: signer}, ctx
}

// stream opens a terminal session of project and reads until span ends or a
// call fails, as the gateway's terminal stream does (one call at a time, the
// first failure ends it). It returns the calls made and the failure.
func (f fairCaller) stream(ctx, span context.Context, project, session string, bound, pause time.Duration, slowest *atomic.Int64) (int, error) {
	calls, cursor := 0, uint64(0)
	op := "open"
	for span.Err() == nil {
		start := time.Now()
		callCtx, done := context.WithTimeout(ctx, bound)
		r, e := f.call(callCtx, project, session, op, cursor)
		done()
		if e != nil {
			return calls, e
		}
		if slowest != nil {
			slowest.Store(max(slowest.Load(), int64(time.Since(start))))
		}
		calls++
		op, cursor = "read", r.NextOffset
		time.Sleep(pause)
	}
	return calls, nil
}

func TestBRW81BusyProjectDoesNotCloseAnotherProjectsTerminal(t *testing.T) {
	projA, projB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	guest := &fairGuest{stall: map[string]time.Duration{}, running: map[string]int{}, maxRunning: map[string]int{}}
	f, ctx := fairRelay(t, guest)
	span, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer stop()
	var wg sync.WaitGroup
	var aCalls atomic.Int32
	aErr := make(chan error, 4)
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, e := f.stream(ctx, span, projA, strings.Repeat(string(rune('c'+i)), 32), 8*time.Second, 0, nil)
			aCalls.Add(int32(n))
			if e != nil {
				aErr <- e
			}
		}()
	}
	var slowest atomic.Int64
	bCalls, e := f.stream(ctx, span, projB, strings.Repeat("1", 32), 8*time.Second, 10*time.Millisecond, &slowest)
	wg.Wait()
	close(aErr)
	if e != nil {
		t.Fatal("project B's terminal closed", e)
	}
	for e := range aErr {
		t.Fatal("project A's own terminal closed", e)
	}
	maxTotal, maxRunning := guest.maxima()
	if bCalls < 30 || aCalls.Load() < 100 || maxTotal > 2 || maxRunning[projA] > 1 || maxRunning[projB] > 1 {
		t.Fatal("calls and node concurrency", bCalls, aCalls.Load(), maxTotal, maxRunning)
	}
	if d := time.Duration(slowest.Load()); d > 500*time.Millisecond {
		t.Fatal("project B waited behind project A", d)
	}
}

func TestBRW81StalledGuestDoesNotStallAnotherProject(t *testing.T) {
	projA, projB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	guest := &fairGuest{stall: map[string]time.Duration{projA: 600 * time.Millisecond}, running: map[string]int{}, maxRunning: map[string]int{}}
	f, ctx := fairRelay(t, guest)
	span, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	var wg sync.WaitGroup
	var busy atomic.Int32
	for i := range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for span.Err() == nil {
				// A's terminals give up after 100 ms and reattach.
				_, e := f.stream(ctx, span, projA, strings.Repeat(string(rune('c'+i)), 32), 100*time.Millisecond, 0, nil)
				if errors.Is(e, terminalrelay.ErrBusy) {
					busy.Add(1)
				}
			}
		}()
	}
	var slowest atomic.Int64
	bCalls, e := f.stream(ctx, span, projB, strings.Repeat("1", 32), 8*time.Second, 10*time.Millisecond, &slowest)
	wg.Wait()
	if e != nil {
		t.Fatal("project B's terminal closed", e)
	}
	maxTotal, maxRunning := guest.maxima()
	if busy.Load() != 0 || bCalls < 30 || maxTotal > 2 || maxRunning[projA] != 1 {
		t.Fatal("stalled project", busy.Load(), bCalls, maxTotal, maxRunning)
	}
	if d := time.Duration(slowest.Load()); d > 300*time.Millisecond {
		t.Fatal("project B waited behind project A's stalled guest", d)
	}
}
