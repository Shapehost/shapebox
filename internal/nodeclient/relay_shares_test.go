package nodeclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"github.com/coder/websocket"
)

func TestRelayProjectPercentConfig(t *testing.T) {
	raw, e := json.Marshal(Config{})
	if e != nil || strings.Contains(string(raw), "relay_project_percent") {
		t.Fatal("legacy config changed", string(raw))
	}
	if (Config{}).relayProjectPercent() != DefaultRelayProjectPercent || (Config{RelayProjectPercent: 100}).relayProjectPercent() != 100 {
		t.Fatal("default")
	}
	base := Config{ServerURL: "https://control.test", ServerCAFile: "/a", NodeCAFile: "/b", TicketFile: "/c", StateDirectory: "/d"}
	for _, v := range []int{0, 1, 50, 100} {
		c := base
		c.RelayProjectPercent = v
		if e := c.Validate(); e != nil {
			t.Fatal(v, e)
		}
	}
	for _, v := range []int{-1, 101, 1000} {
		c := base
		c.RelayProjectPercent = v
		if c.Validate() == nil {
			t.Fatal("accepted", v)
		}
	}
	for _, c := range []struct{ capacity, percent, share int }{{2, 50, 1}, {4, 50, 2}, {2, 100, 2}, {4, 1, 1}, {4, 75, 3}} {
		s := newRelayStreams(c.capacity, c.percent)
		total, _, project := s.pool.Limits()
		if total != c.capacity || project != c.share {
			t.Fatal(c, total, project)
		}
	}
}

func TestRelayStreamsAdmitReleaseOnce(t *testing.T) {
	s := newRelayStreams(4, 50)
	for _, id := range []string{"a1", "a2"} {
		if _, ok := s.admit(id, "a"); !ok {
			t.Fatal(id)
		}
	}
	if scope, ok := s.admit("a3", "a"); ok || scope != streamlimit.ScopeProject {
		t.Fatal("project flood", scope)
	}
	if scope, ok := s.admit("a1", "b"); ok || scope != streamlimit.ScopeGlobal {
		t.Fatal("duplicate id admitted", scope)
	}
	if _, ok := s.admit("b1", "b"); !ok {
		t.Fatal("other project starved")
	}
	s.release("a1")
	s.release("a1")
	s.release("unknown")
	if s.inUse() != 2 {
		t.Fatal("double release", s.inUse())
	}
	s.release("a2")
	s.release("b1")
	if s.inUse() != 0 || len(s.held) != 0 {
		t.Fatal("leak", s.inUse(), len(s.held))
	}
}

// relayKind adapts one relay (desktop, file stream, preview) to the harness.
type relayKind struct {
	name            string
	capacity, share int
	echoAck         bool
	typed           bool // the relay types project-share refusals when announced
	run             func(c *Client, ctx context.Context, conn *websocket.Conn, refusals bool, origin string, client *http.Client, open func(context.Context, string) (net.Conn, error)) error
	open            func(seq uint64, id, project, stream string) any
	close           func(seq uint64, id, stream string) any
}

func hexID(n int) string { return fmt.Sprintf("%032x", n) }

const testNode = "node-a"

func relayKinds() []relayKind {
	nonce := strings.Repeat("e", 64)
	desktop := relayKind{name: "desktop", capacity: desktopRelayStreams, share: 1, typed: true,
		run: func(c *Client, ctx context.Context, conn *websocket.Conn, refusals bool, origin string, client *http.Client, open func(context.Context, string) (net.Conn, error)) error {
			return c.desktopRelaySession(ctx, relayLink{}, conn, refusals, testNode, "/unused", origin, client, DesktopHelpers{Open: func(ctx context.Context, _ string, o guestdesktop.Open, _ executiongrant.Grant) (net.Conn, error) {
				return open(ctx, o.Identity.AttachmentID)
			}})
		},
		open: func(seq uint64, id, project, stream string) any {
			r := guestdesktop.Runtime{ProjectID: project, MachineID: hexID(2), AssignmentID: hexID(3), StartOperationID: hexID(4), StartCommandSHA256: strings.Repeat("5", 64), NodeID: testNode, NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1}
			o := guestdesktop.Open{Version: 1, Identity: guestdesktop.Identity{Runtime: r, Policy: guestdesktop.FixedPolicy(), Epochs: guestdesktop.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: hexID(9), DesktopEpoch: hexID(10)}, SessionID: hexID(7), AttachmentID: stream, Mode: guestdesktop.ModeView}, ExpiresAt: time.Now().UTC().Add(20 * time.Second)}
			return desktoprelay.Request{ID: id, Sequence: seq, Open: &o, Nonce: nonce}
		},
		close: func(seq uint64, id, stream string) any {
			return desktoprelay.Request{ID: id, Sequence: seq, Close: stream}
		},
	}
	file := relayKind{name: "file stream", capacity: fileStreamRelayStreams, share: 1, typed: true,
		run: func(c *Client, ctx context.Context, conn *websocket.Conn, refusals bool, origin string, client *http.Client, open func(context.Context, string) (net.Conn, error)) error {
			return c.fileStreamRelaySession(ctx, relayLink{}, conn, refusals, testNode, "/unused", origin, client, FileStreamHelpers{Open: func(ctx context.Context, _ string, _ string, command guestfilestream.Command, _ guestfilestream.Descriptor, _ executiongrant.Grant) (net.Conn, error) {
				return open(ctx, command.TransferID)
			}})
		},
		open: func(seq uint64, id, project, stream string) any {
			now := time.Now().UTC()
			hash := strings.Repeat("b", 64)
			c := guestfilestream.Command{Version: 2, Runtime: guestfilestream.Runtime{ProjectID: project, MachineID: hexID(2), AssignmentID: hexID(3), StartOperationID: hexID(4), StartCommandSHA256: hash, NodeID: testNode, NodeGenerationSHA256: hash, MachineGeneration: 1, AssignmentEpoch: 1, GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: hexID(9)}, TransferID: stream, Action: "put", Name: "file.bin", Size: 17, ContentSHA256: hash, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			h, _ := c.SHA256()
			d := guestfilestream.Descriptor{Version: 2, TransferID: stream, CommandSHA256: h, Size: 17, ContentSHA256: hash}
			q := filestreamrelay.Request{ID: id, Sequence: seq, Open: &filestreamrelay.Operation{Action: "write", Command: c, Descriptor: &d}, Nonce: nonce}
			q.Grant.Payload.ExpiresAt = now.Add(time.Minute)
			return q
		},
		close: func(seq uint64, id, stream string) any {
			return filestreamrelay.Request{ID: id, Sequence: seq, Close: stream}
		},
	}
	preview := relayKind{name: "preview", capacity: previewRelayStreams, share: 2, echoAck: true,
		run: func(c *Client, ctx context.Context, conn *websocket.Conn, _ bool, origin string, client *http.Client, open func(context.Context, string) (net.Conn, error)) error {
			return c.previewRelaySession(ctx, relayLink{}, conn, testNode, "/unused", origin, client, PreviewHelpers{Open: func(ctx context.Context, _ string, o guestpreview.Open, _ executiongrant.Grant) (net.Conn, error) {
				return open(ctx, o.Identity.AttachmentID)
			}})
		},
		open: func(seq uint64, id, project, stream string) any {
			r := guestpreview.Runtime{ProjectID: project, MachineID: hexID(2), AssignmentID: hexID(3), StartOperationID: hexID(4), StartCommandSHA256: strings.Repeat("5", 64), NodeID: testNode, NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1}
			o := guestpreview.Open{Version: 1, Identity: guestpreview.Identity{Runtime: r, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: hexID(9)}, RouteID: hexID(8), AttachmentID: stream}, ExpiresAt: time.Now().UTC().Add(20 * time.Second)}
			return previewrelay.Request{ID: id, Sequence: seq, Open: &o, Nonce: nonce}
		},
		close: func(seq uint64, id, stream string) any {
			return previewrelay.Request{ID: id, Sequence: seq, Close: stream}
		},
	}
	return []relayKind{desktop, file, preview}
}

// relayHarness plays the control plane for one node relay session: it sends
// requests on the control connection, accepts the node's data connections
// and owns the guest side of every helper connection.
type relayHarness struct {
	t       *testing.T
	kind    relayKind
	ctx     context.Context
	conn    *websocket.Conn
	seq     uint64
	ids     int
	streams *relayStreams
	done    chan error

	mu         sync.Mutex
	guests     map[string]net.Conn
	data       map[string]*websocket.Conn
	helperFail atomic.Bool
	dataReject atomic.Bool
	// slowClose delays closing the node's end of every helper connection,
	// which the node does while it tears a stream down.
	slowClose atomic.Int64
	// ackHold, when set (under mu), parks the data handler after it wrote
	// the ready ack, as a descheduled handler goroutine would be.
	ackHold chan struct{}
	refusal string // Response.Refusal of the last call
}

// slowConn delays Close by the harness's slowClose.
type slowConn struct {
	net.Conn
	h *relayHarness
}

func (c slowConn) Close() error {
	time.Sleep(time.Duration(c.h.slowClose.Load()))
	return c.Conn.Close()
}

func startRelay(t *testing.T, kind relayKind) *relayHarness {
	t.Helper()
	return startRelayTyped(t, kind, false)
}

// startRelayTyped starts a session as if the control plane's upgrade had
// (refusals) or had not announced typed refusals.
func startRelayTyped(t *testing.T, kind relayKind, refusals bool) *relayHarness {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	h := &relayHarness{t: t, kind: kind, ctx: ctx, done: make(chan error, 1), guests: map[string]net.Conn{}, data: map[string]*websocket.Conn{}}
	dataServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.dataReject.Load() {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{r.Header.Get("Sec-WebSocket-Protocol")}})
		if e != nil {
			return
		}
		defer c.CloseNow()
		_, raw, e := c.Read(r.Context())
		var hello map[string]string
		if e != nil || json.Unmarshal(raw, &hello) != nil {
			return
		}
		ack := map[string]any{"ready": true}
		if kind.echoAck {
			ack = map[string]any{"ready": true, "nonce": hello["nonce"], "attachment_id": hello["attachment_id"], "request_sha256": hello["request_sha256"]}
		}
		b, _ := json.Marshal(ack)
		// Recorded before the ack: the node answers the open as soon as it
		// reads the ack, and the test may look the connection up next.
		h.mu.Lock()
		h.data[hello["attachment_id"]] = c
		hold := h.ackHold
		h.mu.Unlock()
		if c.Write(r.Context(), websocket.MessageText, b) != nil {
			return
		}
		if hold != nil {
			select {
			case <-hold:
			case <-r.Context().Done():
			}
		}
		for {
			if _, _, e := c.Read(r.Context()); e != nil {
				return
			}
		}
	}))
	t.Cleanup(dataServer.Close)
	open := func(ctx context.Context, stream string) (net.Conn, error) {
		if h.helperFail.Load() {
			return nil, fmt.Errorf("helper refused")
		}
		node, guest := net.Pipe()
		h.mu.Lock()
		h.guests[stream] = guest
		h.mu.Unlock()
		return slowConn{node, h}, nil
	}
	captured := make(chan *relayStreams, 1)
	relayStreamsHook = func(s *relayStreams) { captured <- s }
	t.Cleanup(func() { relayStreamsHook = nil })
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			h.done <- e
			return
		}
		defer c.CloseNow()
		h.done <- kind.run(&Client{}, ctx, c, refusals, dataServer.URL, dataServer.Client(), open)
	}))
	t.Cleanup(control.Close)
	conn, _, e := websocket.Dial(ctx, control.URL, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { conn.CloseNow() })
	h.conn = conn
	select {
	case h.streams = <-captured:
	case <-ctx.Done():
		t.Fatal("session did not start")
	}
	return h
}

func (h *relayHarness) call(q func(seq uint64, id string) any) bool {
	h.t.Helper()
	h.seq++
	h.ids++
	id := hexID(1000 + h.ids)
	b, e := json.Marshal(q(h.seq, id))
	if e != nil || h.conn.Write(h.ctx, websocket.MessageText, b) != nil {
		h.t.Fatal("write", e)
	}
	for {
		_, raw, e := h.conn.Read(h.ctx)
		if e != nil {
			h.t.Fatal("read", e)
		}
		var r struct {
			ID      string `json:"id"`
			OK      bool   `json:"ok"`
			Refusal string `json:"refusal"`
		}
		if json.Unmarshal(raw, &r) != nil {
			h.t.Fatal("response", string(raw))
		}
		if r.ID == id {
			h.refusal = r.Refusal
			return r.OK
		}
	}
}

func (h *relayHarness) open(project, stream string) bool {
	h.t.Helper()
	return h.call(func(seq uint64, id string) any { return h.kind.open(seq, id, project, stream) })
}

func (h *relayHarness) closeStream(stream string) {
	h.t.Helper()
	if !h.call(func(seq uint64, id string) any { return h.kind.close(seq, id, stream) }) {
		h.t.Fatal("close refused", stream)
	}
}

// settle waits until the session holds exactly n stream slots.
func (h *relayHarness) settle(n int) {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for h.streams.inUse() != n {
		if time.Now().After(deadline) {
			h.t.Fatalf("held %d stream slots, want %d", h.streams.inUse(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A flood from one project stops at its share of the node's relay streams
// while another project can still attach; every slot is released once.
func TestNodeRelayProjectShareUnderFlood(t *testing.T) {
	for _, kind := range relayKinds() {
		t.Run(kind.name, func(t *testing.T) {
			h := startRelay(t, kind)
			a, b, c := hexID(0xa), hexID(0xb), hexID(0xc)
			var held []string
			for i := 0; i < kind.share; i++ {
				s := hexID(100 + i)
				if !h.open(a, s) {
					t.Fatal("project a within share refused", i)
				}
				held = append(held, s)
			}
			for i := 0; i < 3; i++ {
				if h.open(a, hexID(150+i)) {
					t.Fatal("project a exceeded its share")
				}
			}
			for i := 0; i < kind.share; i++ {
				s := hexID(200 + i)
				if !h.open(b, s) {
					t.Fatal("project b starved by project a", i)
				}
				held = append(held, s)
			}
			if h.open(c, hexID(300)) {
				t.Fatal("global bound exceeded")
			}
			h.settle(kind.capacity)
			if h.open(a, held[0]) {
				t.Fatal("duplicate stream admitted")
			}
			h.closeStream(held[0])
			h.settle(kind.capacity - 1)
			if !h.open(a, hexID(400)) {
				t.Fatal("released share not reusable")
			}
			for _, s := range append(held[1:], hexID(400)) {
				h.closeStream(s)
			}
			h.settle(0)
		})
	}
}

// Every exit path of an admitted stream releases its slot exactly once:
// helper open failure, data dial failure, close request, data stream end,
// guest end and session end.
func TestNodeRelayStreamsReleasedOnEveryExitPath(t *testing.T) {
	for _, kind := range relayKinds() {
		t.Run(kind.name, func(t *testing.T) {
			h := startRelay(t, kind)
			a, b := hexID(0xa), hexID(0xb)
			h.helperFail.Store(true)
			if h.open(a, hexID(1)) {
				t.Fatal("helper failure opened")
			}
			h.settle(0)
			h.helperFail.Store(false)
			h.dataReject.Store(true)
			if h.open(a, hexID(2)) {
				t.Fatal("data dial failure opened")
			}
			h.settle(0)
			h.dataReject.Store(false)

			if !h.open(a, hexID(3)) {
				t.Fatal("open")
			}
			h.settle(1)
			h.closeStream(hexID(3))
			h.settle(0)

			// The data handler stays parked after its ack until the lookup:
			// the connection must already be recorded when the open answers.
			hold := make(chan struct{})
			var released sync.Once
			release := func() { released.Do(func() { close(hold) }) }
			t.Cleanup(release)
			h.mu.Lock()
			h.ackHold = hold
			h.mu.Unlock()
			if !h.open(a, hexID(4)) {
				t.Fatal("open")
			}
			h.mu.Lock()
			data := h.data[hexID(4)]
			h.ackHold = nil
			h.mu.Unlock()
			release()
			if data == nil {
				t.Fatal("no data connection")
			}
			data.CloseNow()
			h.settle(0)

			if !h.open(a, hexID(5)) {
				t.Fatal("open")
			}
			h.mu.Lock()
			guest := h.guests[hexID(5)]
			h.mu.Unlock()
			guest.Close()
			h.settle(0)

			// After all of the above project a still has its whole share.
			for i := 0; i < kind.share; i++ {
				if !h.open(a, hexID(10+i)) {
					t.Fatal("share leaked", i)
				}
			}
			if !h.open(b, hexID(20)) {
				t.Fatal("open b")
			}
			h.settle(kind.share + 1)
			h.conn.CloseNow()
			select {
			case <-h.done:
			case <-h.ctx.Done():
				t.Fatal("session did not end")
			}
			if n := h.streams.inUse(); n != 0 || len(h.streams.held) != 0 {
				t.Fatal("session end leaked", n)
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			for id, g := range h.guests {
				if _, e := g.Write([]byte{0}); e == nil {
					t.Fatal("guest left open after session end", id)
				}
			}
		})
	}
}

// A project-share refusal is typed capacity only on a connection whose
// control plane announced it, and only for the project share: the global
// bound and a duplicate stream id stay untyped, and so does every refusal
// on a connection without the announcement (older control planes reject
// unknown response fields). Preview refusals are never typed.
func TestNodeRelayTypesOnlyAnnouncedProjectShareRefusals(t *testing.T) {
	for _, kind := range relayKinds() {
		for _, announced := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/announced=%v", kind.name, announced), func(t *testing.T) {
				h := startRelayTyped(t, kind, announced)
				a, b, c := hexID(0xa), hexID(0xb), hexID(0xc)
				for i := 0; i < kind.share; i++ {
					if !h.open(a, hexID(100+i)) || h.refusal != "" {
						t.Fatal("open a", i, h.refusal)
					}
				}
				want := ""
				if announced && kind.typed {
					want = noderelay.RefusalCapacity
				}
				if h.open(a, hexID(150)) || h.refusal != want {
					t.Fatalf("project share refusal %q, want %q", h.refusal, want)
				}
				for i := 0; i < kind.capacity-kind.share; i++ {
					if !h.open(b, hexID(200+i)) {
						t.Fatal("open b", i)
					}
				}
				// The pool is full: a project below its share gets the
				// untyped refusal, a project at its share still its own.
				if h.open(c, hexID(300)) || h.refusal != "" {
					t.Fatalf("global refusal typed %q", h.refusal)
				}
				if h.open(a, hexID(151)) || h.refusal != want {
					t.Fatalf("project share refusal with a full pool %q, want %q", h.refusal, want)
				}
				if h.open(c, hexID(100)) || h.refusal != "" {
					t.Fatalf("duplicate stream refusal typed %q", h.refusal)
				}
			})
		}
	}
}

// A close request is answered only after the stream released its slot, so the
// control plane, which releases the machine's attachment (or the transfer)
// after that answer, can admit a same-project reattach that the node then
// accepts even when the node's teardown is slow. Preview closes are not
// followed by an attachment release and keep answering at once.
func TestNodeRelayCloseAnsweredAfterSlotRelease(t *testing.T) {
	for _, kind := range relayKinds() {
		if !kind.typed {
			continue
		}
		t.Run(kind.name, func(t *testing.T) {
			h := startRelay(t, kind)
			a := hexID(0xa)
			if !h.open(a, hexID(1)) {
				t.Fatal("open")
			}
			h.slowClose.Store(int64(200 * time.Millisecond))
			start := time.Now()
			h.closeStream(hexID(1))
			if n := h.streams.inUse(); n != 0 {
				t.Fatal("close answered before the slot was released", n, time.Since(start))
			}
			if !h.open(a, hexID(2)) {
				t.Fatal("reattach after the close answer refused")
			}
			// A teardown slower than the bound is answered at the bound.
			h.slowClose.Store(int64(2 * relayCloseWait))
			start = time.Now()
			h.closeStream(hexID(2))
			if waited := time.Since(start); waited < relayCloseWait || waited > 2*relayCloseWait {
				t.Fatal("close wait bound", waited)
			}
			h.settle(0)
			// Closing an unknown stream answers at once.
			start = time.Now()
			h.closeStream(hexID(3))
			if waited := time.Since(start); waited > relayCloseWait/2 {
				t.Fatal("unknown close waited", waited)
			}
		})
	}
}

func TestTypedRefusalsNeedTheUpgradeAnnouncement(t *testing.T) {
	with := &http.Response{Header: http.Header{}}
	with.Header.Set(noderelay.RefusalsHeader, noderelay.RefusalCapacity)
	other := &http.Response{Header: http.Header{}}
	other.Header.Set(noderelay.RefusalsHeader, "everything")
	if !typedRefusals(with) || typedRefusals(other) || typedRefusals(&http.Response{Header: http.Header{}}) || typedRefusals(nil) {
		t.Fatal("announcement")
	}
	if openRefusal(true, streamlimit.ScopeProject) != noderelay.RefusalCapacity || openRefusal(false, streamlimit.ScopeProject) != "" || openRefusal(true, streamlimit.ScopeGlobal) != "" || openRefusal(true, "") != "" {
		t.Fatal("refusal")
	}
}
