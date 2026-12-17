package streamdriver

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestfile"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Secrets the fake hands out; tests assert they never reach a result.
const (
	fakeCookie = "secret-cookie-value"
	fakeCSRF   = "secret-csrf-value"
)

var (
	testProject = strings.Repeat("a", 32)
	testMachine = strings.Repeat("b", 32)
)

type closeSpec struct {
	code   websocket.StatusCode
	reason string
}

// fakeGateway is an in-process control plane for the three browser stream
// gateways. It follows the real gateways' contract: cookie, Origin and one
// exact subprotocol on the upgrade; the ticket as the first text message;
// one-use tickets; typed close frames after the upgrade.
type fakeGateway struct {
	mutateTransfer func(string, *userclient.FileTransfer)
	t              *testing.T
	server         *httptest.Server

	mu       sync.Mutex
	seq      int
	tickets  map[string]string // ticket -> session/transfer ID
	used     map[string]bool
	issued   []string
	files    map[string][]byte
	xfers    map[string]*fakeTransfer
	revoked  map[string]bool
	attaches int

	// Knobs.
	refuse      int             // HTTP status for every upgrade (0: none)
	onTicket    *closeSpec      // close right after a valid ticket
	afterSteps  int             // with midClose, drop or stall: steps served first
	midClose    *closeSpec      // typed close mid-stream
	drop        bool            // drop the transport mid-stream, no close frame
	stall       bool            // stop answering mid-stream
	corrupt     bool            // corrupt echo, framebuffer coverage or file bytes
	gap         bool            // terminal read answers gap
	holdRead    chan struct{}   // hold the first post-ack read until disconnect
	noEcho      bool            // terminal acknowledges input but never echoes it
	noise       int             // terminal output bytes written before each echo
	endClose    *closeSpec      // terminal/file: close used after a normal end
	resuming    bool            // terminal create answers a wake in progress
	failRelease bool            // file release refused
	failRevoke  bool            // desktop revoke refused
	badCommit   bool            // commit answers a non-committed phase
	ackSkew     uint64          // terminal input ack sequence offset
	wrongEpoch  bool            // terminal answers another agent epoch after open
	openStatus  string          // terminal open result status (default running)
	dropCreate  bool            // drop the first terminal create's reply
	skewNext    bool            // terminal read answers a next offset one too far
	chunk       int             // terminal reads return at most this many bytes
	wrongSess   bool            // terminal answers another session ID after open
	closeAnswer string          // terminal close answer: "running" or "noflag"
	badVersion  bool            // desktop server sends RFB 3.3
	longName    bool            // desktop ServerInit name of 129 bytes
	rectOutside bool            // desktop adds a rectangle past the framebuffer
	colourMap   bool            // desktop sends SetColourMapEntries before the update
	badReceipt  bool            // receipt names another descriptor
	putReceipt  bool            // prepared upload carries a terminal receipt
	noReceipt   bool            // file download status without a receipt
	putPrepared bool            // upload prepare answers "prepared", not "allocated"
	extraData   bool            // file stream sends a byte after its status
	refuseTerm  bool            // terminal create answers 409 conflict
	readNoFlag  bool            // terminal reads answer closed without the flag
	badPixel    bool            // desktop ServerInit with another pixel format
	badEncoding bool            // desktop rectangle with a non-Raw encoding
	textFrame   bool            // desktop sends its Bell as a text message
	skewStatus  bool            // file stream status names another command
	putStreamed bool            // upload status "streamed" instead of "prepared"
	releasing   bool            // release answers phase "releasing"
	commitLate  bool            // commit answers "releasing" with a committed receipt
	slowCreate  time.Duration   // delay before answering a create
	firstSkew   bool            // terminal read answers a first offset past the cursor
	skewDesc    bool            // file stream status carries another descriptor
	overlap     bool            // desktop answers two copies of the left half of a request
	released    map[string]bool // transfer IDs released or canceled
	keys        []string        // terminal create keys, in order
	region      [2]uint16       // desktop framebuffer size
	steps       map[string]int
	ticketSeen  map[string]bool
	creates     map[string]int
}

type fakeTransfer struct {
	t       userclient.FileTransfer
	content []byte
}

func newFakeGateway(t *testing.T) *fakeGateway {
	g := &fakeGateway{t: t, tickets: map[string]string{}, used: map[string]bool{}, files: map[string][]byte{}, xfers: map[string]*fakeTransfer{}, revoked: map[string]bool{}, region: [2]uint16{320, 200}, released: map[string]bool{}, steps: map[string]int{}, ticketSeen: map[string]bool{}, creates: map[string]int{}}
	g.server = httptest.NewServer(http.HandlerFunc(g.serve))
	t.Cleanup(g.server.Close)
	return g
}

func (g *fakeGateway) id(prefix byte) string {
	g.seq++
	s := []byte(strings.Repeat("0", 32))
	s[0] = prefix
	n := g.seq
	for i := 31; n > 0; i-- {
		s[i] = "0123456789abcdef"[n%16]
		n /= 16
	}
	return string(s)
}

func (g *fakeGateway) client(t *testing.T) *userclient.Client {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c, err := userclient.Open(userclient.Config{Origin: g.server.URL, StateDirectory: dir, DevLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	if err = c.Login(context.Background(), "load@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	return c
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (g *fakeGateway) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/login" {
		http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: fakeCookie, Path: "/", HttpOnly: true})
		writeJSON(w, 200, map[string]any{"user": map[string]string{"id": "user1"}, "csrf": fakeCSRF, "expires_at": time.Now().Add(time.Hour)})
		return
	}
	// Every call carries the session cookie; mutations carry Origin and CSRF.
	if c, err := r.Cookie("shapebox-dev"); err != nil || c.Value != fakeCookie {
		writeJSON(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	if r.Method != http.MethodGet && (r.Header.Get("Origin") != g.server.URL || r.Header.Get("X-CSRF-Token") != fakeCSRF) {
		writeJSON(w, 403, map[string]string{"error": "invalid_origin"})
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	if len(parts) < 4 || parts[0] != testProject || parts[1] != "machines" || parts[2] != testMachine {
		writeJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	kind := parts[3]
	switch {
	case len(parts) == 4 && r.Method == http.MethodPost:
		g.create(w, r, kind)
	case len(parts) == 6 && parts[5] == "tickets" && r.Method == http.MethodPost:
		g.ticket(w, r, kind, parts[4])
	case len(parts) == 6 && (parts[5] == "attach" || parts[5] == "stream") && r.Method == http.MethodGet:
		g.attach(w, r, kind, parts[4])
	case len(parts) == 5 && kind == "desktops" && r.Method == http.MethodDelete:
		if g.failRevoke {
			writeJSON(w, 500, map[string]string{"error": "internal_error"})
			return
		}
		g.mu.Lock()
		g.revoked[parts[4]] = true
		g.mu.Unlock()
		writeJSON(w, 200, map[string]string{"id": parts[4], "phase": "revoked"})
	case len(parts) == 6 && kind == "file-transfers" && r.Method == http.MethodPost:
		g.transferAction(w, parts[4], parts[5])
	default:
		writeJSON(w, 405, map[string]string{"error": "method_not_allowed"})
	}
}

func (g *fakeGateway) create(w http.ResponseWriter, r *http.Request, kind string) {
	if g.slowCreate > 0 {
		time.Sleep(g.slowCreate)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.creates[kind]++
	switch kind {
	case "terminals":
		var in struct {
			Key      string            `json:"key"`
			OpenSpec guestpty.OpenSpec `json:"open_spec"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Key == "" || in.OpenSpec.Validate() != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid_request"})
			return
		}
		g.keys = append(g.keys, in.Key)
		if g.refuseTerm {
			writeJSON(w, 409, map[string]string{"error": "conflict"})
			return
		}
		if g.dropCreate && g.creates[kind] == 1 {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		if g.resuming {
			writeJSON(w, 202, map[string]string{"status": "resuming"})
			return
		}
		writeJSON(w, 202, map[string]any{"terminal": map[string]string{"id": g.id('7')}, "replayed": false})
	case "desktops":
		var in struct {
			Key  string `json:"key"`
			Mode string `json:"mode"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.Key) < 16 || (in.Mode != "view" && in.Mode != "control") {
			writeJSON(w, 400, map[string]string{"error": "invalid_request"})
			return
		}
		writeJSON(w, 202, map[string]any{"desktop": map[string]string{"id": g.id('d'), "phase": "ready"}, "replayed": false})
	case "file-transfers":
		var in struct {
			Key string `json:"key"`
			userclient.FileTransferInput
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Key == "" {
			writeJSON(w, 400, map[string]string{"error": "invalid_request"})
			return
		}
		id := g.id('f')
		g.xfers[id] = &fakeTransfer{t: userclient.FileTransfer{ID: id, Input: in.FileTransferInput, Phase: "pending_discovery", ExpiresAt: time.Now().Add(time.Minute)}}
		writeJSON(w, 202, map[string]any{"transfer": g.xfers[id].t})
	default:
		writeJSON(w, 404, map[string]string{"error": "not_found"})
	}
}

func (g *fakeGateway) ticket(w http.ResponseWriter, r *http.Request, kind, id string) {
	var body map[string]string
	json.NewDecoder(r.Body).Decode(&body)
	if kind == "terminals" && body["mode"] != "control" {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	tok := "tkt-" + g.id('e') + "-secret"
	g.tickets[tok] = id
	g.issued = append(g.issued, tok)
	writeJSON(w, 201, map[string]any{"ticket": tok, "expires_at": time.Now().Add(30 * time.Second)})
}

func command(x userclient.FileTransfer) fs.Command {
	now := time.Now().UTC()
	h := strings.Repeat("c", 64)
	return fs.Command{Version: 2, Runtime: fs.Runtime{GuestBootID: "11111111-1111-4111-8111-111111111111", AgentEpoch: strings.Repeat("e", 32), ProjectID: testProject, MachineID: testMachine, AssignmentID: strings.Repeat("1", 32), StartOperationID: strings.Repeat("2", 32), StartCommandSHA256: h, NodeID: "node-1", NodeGenerationSHA256: h, MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: x.ID, Action: x.Input.Action, Name: x.Input.Name, Size: x.Input.Size, MaxBytes: x.Input.MaxBytes, ContentSHA256: x.Input.ContentSHA256, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
}

func (g *fakeGateway) transferAction(w http.ResponseWriter, id, action string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	x := g.xfers[id]
	if x == nil {
		writeJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	now := time.Now().UTC()
	switch action {
	case "prepare":
		c := command(x.t)
		h, _ := c.SHA256()
		d := fs.Descriptor{Version: 2, TransferID: id, CommandSHA256: h, Size: x.t.Input.Size, ContentSHA256: x.t.Input.ContentSHA256}
		x.t.Phase = "allocated"
		if x.t.Input.Action == "get" {
			content, ok := g.files[x.t.Input.Name]
			if !ok {
				writeJSON(w, 409, map[string]string{"error": "not_found"})
				return
			}
			x.content = content
			d.Size, d.ContentSHA256 = int64(len(content)), guestfile.ContentHash(content)
			x.t.Phase = "prepared"
		}
		if g.putPrepared && x.t.Input.Action == "put" {
			x.t.Phase = "prepared"
		}
		x.t.Command, x.t.Descriptor = &c, &d
	case "commit":
		if x.t.Phase != "prepared" || x.t.Input.Action != "put" {
			writeJSON(w, 409, map[string]string{"error": "conflict"})
			return
		}
		g.files[x.t.Input.Name] = x.content
		h, _ := x.t.Command.SHA256()
		dh, _ := x.t.Descriptor.SHA256()
		x.t.Phase, x.t.Receipt = "committed", &fs.Receipt{Version: 2, TransferID: id, CommandSHA256: h, DescriptorSHA256: dh, State: "committed", CompletedAt: now}
		if g.badCommit {
			x.t.Phase, x.t.Receipt = "prepared", nil
		}
		if g.commitLate {
			x.t.Phase = "releasing"
		}
	case "release":
		if g.failRelease {
			writeJSON(w, 503, map[string]string{"error": "file_stream_unavailable"})
			return
		}
		g.released[id] = true
		if x.t.Command == nil {
			x.t.Phase = "canceled"
			break
		}
		h, _ := x.t.Command.SHA256()
		dh, _ := x.t.Descriptor.SHA256()
		x.t.Phase, x.t.Receipt = "released", &fs.Receipt{Version: 2, TransferID: id, CommandSHA256: h, DescriptorSHA256: dh, State: "released", CompletedAt: now}
		if g.releasing {
			x.t.Phase, x.t.Receipt = "releasing", nil
		}
	default:
		writeJSON(w, 405, map[string]string{"error": "method_not_allowed"})
		return
	}
	if g.mutateTransfer != nil {
		g.mutateTransfer(action, &x.t)
	}
	writeJSON(w, 200, x.t)
}

var protocols = map[string]string{"terminals": userclient.TerminalProtocol, "desktops": userclient.DesktopProtocol, "file-transfers": userclient.FileStreamProtocol}

func (g *fakeGateway) attach(w http.ResponseWriter, r *http.Request, kind, id string) {
	if g.refuse != 0 {
		writeJSON(w, g.refuse, map[string]string{"error": strings.TrimSuffix(kind, "s") + "_capacity"})
		return
	}
	if r.Header.Get("Origin") != g.server.URL || r.Header.Get("Sec-WebSocket-Protocol") != protocols[kind] {
		writeJSON(w, 400, map[string]string{"error": "invalid_subprotocol"})
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocols[kind]}, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer c.CloseNow()
	ctx := r.Context()
	typ, b, err := c.Read(ctx)
	var first struct {
		Ticket string `json:"ticket"`
	}
	if err != nil || typ != websocket.MessageText || json.Unmarshal(b, &first) != nil {
		c.Close(4002, "invalid_message")
		return
	}
	g.mu.Lock()
	g.ticketSeen[first.Ticket] = true
	owner, ok := g.tickets[first.Ticket]
	used := g.used[first.Ticket]
	g.used[first.Ticket] = true
	g.attaches++
	onTicket := g.onTicket
	g.mu.Unlock()
	switch {
	case !ok || owner != id:
		c.Close(4401, "unauthorized")
		return
	case used:
		c.Close(4411, "ticket_used")
		return
	case onTicket != nil:
		c.Close(onTicket.code, onTicket.reason)
		return
	}
	switch kind {
	case "terminals":
		g.serveTerminal(ctx, c, id)
	case "desktops":
		g.serveDesktop(ctx, c)
	case "file-transfers":
		g.serveFile(ctx, c, id)
	}
}

// fault counts one served step and fires a configured mid-stream fault.
func (g *fakeGateway) fault(c *websocket.Conn, kind string) bool {
	g.mu.Lock()
	g.steps[kind]++
	n := g.steps[kind]
	g.mu.Unlock()
	if n <= g.afterSteps {
		return false
	}
	switch {
	case g.drop:
		c.CloseNow()
		return true
	case g.midClose != nil:
		c.Close(g.midClose.code, g.midClose.reason)
		return true
	case g.stall:
		time.Sleep(1500 * time.Millisecond)
		c.CloseNow()
		return true
	}
	return false
}

func (g *fakeGateway) serveTerminal(ctx context.Context, c *websocket.Conn, id string) {
	epoch := strings.Repeat("e", 32)
	output := []byte("$ ")
	seq := uint64(1)
	send := func(r guestpty.Result) bool {
		r.Version, r.SessionID, r.RequestSHA256 = 1, id, strings.Repeat("f", 64)
		if r.AgentEpoch == "" {
			r.AgentEpoch = epoch
		}
		if g.wrongSess && r.Status != "" && seq > 1 {
			r.SessionID = strings.Repeat("8", 32)
		}
		b, _ := json.Marshal(r)
		return c.Write(ctx, websocket.MessageText, b) == nil
	}
	open := guestpty.Result{Status: "running", NextSequence: seq, NextOffset: uint64(len(output))}
	switch g.openStatus {
	case "exited":
		code := 0
		open = guestpty.Result{Status: "exited", ExitCode: &code}
	case "bad":
		open.NextSequence = 0
	}
	if !send(open) {
		return
	}
	for {
		typ, b, err := c.Read(ctx)
		if err != nil {
			return
		}
		var f terminalFrame
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if typ != websocket.MessageText || d.Decode(&f) != nil {
			c.Close(4002, "invalid_message")
			return
		}
		switch f.Op {
		case "input":
			if f.Sequence != seq || len(f.Data) == 0 || len(f.Data) > 4096 {
				c.Close(4002, "invalid_message")
				return
			}
			if g.fault(c, "terminal") {
				return
			}
			echo := append([]byte(nil), f.Data...)
			if g.corrupt {
				echo[len(echo)/2] ^= 1
			}
			output = append(output, bytes.Repeat([]byte("x"), g.noise)...)
			if !g.noEcho {
				output = append(append(output, echo...), "\r\n$ "...)
			}
			seq++
			r := guestpty.Result{Status: "running", NextSequence: seq + g.ackSkew}
			if g.wrongEpoch {
				r.AgentEpoch = strings.Repeat("9", 32)
			}
			if !send(r) {
				return
			}
		case "read":
			if f.MaxBytes < 1 || f.MaxBytes > maxRead || f.Cursor > uint64(len(output)) {
				c.Close(4002, "invalid_message")
				return
			}
			if g.holdRead != nil && seq > 1 {
				close(g.holdRead)
				_, _, _ = c.Read(ctx)
				return
			}
			if g.readNoFlag && seq > 1 {
				send(guestpty.Result{Status: "closed", NextOffset: f.Cursor})
				continue
			}
			if g.gap {
				send(guestpty.Result{Status: "gap", ErrorCode: "output_gap", FirstOffset: uint64(len(output)), NextOffset: uint64(len(output))})
				continue
			}
			data := output[f.Cursor:]
			if len(data) > f.MaxBytes {
				data = data[:f.MaxBytes]
			}
			if g.chunk > 0 && len(data) > g.chunk {
				data = data[:g.chunk]
			}
			next := f.Cursor + uint64(len(data))
			if g.skewNext && seq > 1 {
				next++
			}
			first := uint64(0)
			if g.firstSkew && seq > 1 {
				first = f.Cursor + 1
			}
			if !send(guestpty.Result{Status: "running", FirstOffset: first, NextOffset: next, Data: data}) {
				return
			}
		case "close":
			answer := guestpty.Result{Status: "closed", Closed: true, NextOffset: uint64(len(output))}
			switch g.closeAnswer {
			case "running":
				answer = guestpty.Result{Status: "running", NextSequence: seq, NextOffset: uint64(len(output))}
			case "noflag":
				answer.Closed = false
			}
			send(answer)
			end := closeSpec{4000, "session_ended"}
			if g.endClose != nil {
				end = *g.endClose
			}
			c.Close(end.code, end.reason)
			return
		default:
			c.Close(4002, "invalid_message")
			return
		}
	}
}

func (g *fakeGateway) serveDesktop(ctx context.Context, c *websocket.Conn) {
	conn := websocket.NetConn(ctx, c, websocket.MessageBinary)
	width, height := g.region[0], g.region[1]
	expect := func(want []byte) bool {
		got := make([]byte, len(want))
		return readFull(conn, got) && bytes.Equal(got, want)
	}
	if g.badVersion {
		conn.Write([]byte("RFB 003.003\n"))
	} else {
		conn.Write(rfbVersion)
	}
	if !expect(rfbVersion) {
		c.Close(4003, "relay_ended")
		return
	}
	conn.Write([]byte{1, 1})
	if !expect([]byte{1}) {
		return
	}
	conn.Write([]byte{0, 0, 0, 0})
	if !expect([]byte{1}) {
		return
	}
	init := make([]byte, 24)
	binary.BigEndian.PutUint16(init[0:], width)
	binary.BigEndian.PutUint16(init[2:], height)
	copy(init[4:20], serverPixelFormat)
	if g.badPixel {
		init[14] = 0
	}
	name := []byte("fake")
	if g.longName {
		name = bytes.Repeat([]byte("n"), 129)
	}
	binary.BigEndian.PutUint32(init[20:], uint32(len(name)))
	conn.Write(append(init, name...))
	if !expect(append([]byte{0, 0, 0, 0}, clientPixelFormat...)) || !expect([]byte{2, 0, 0, 1, 0, 0, 0, 0}) {
		c.Close(4003, "relay_ended")
		return
	}
	for {
		var kind [1]byte
		if !readFull(conn, kind[:]) {
			return
		}
		switch kind[0] {
		case 5:
			var rest [5]byte
			if !readFull(conn, rest[:]) {
				return
			}
			g.mu.Lock()
			g.steps["pointer"]++
			g.mu.Unlock()
		case 3:
			var req [9]byte
			if !readFull(conn, req[:]) {
				return
			}
			if req[0] != 0 {
				c.Close(4003, "relay_ended")
				return
			}
			if g.fault(c, "desktop") {
				return
			}
			x, y := binary.BigEndian.Uint16(req[1:]), binary.BigEndian.Uint16(req[3:])
			w, h := binary.BigEndian.Uint16(req[5:]), binary.BigEndian.Uint16(req[7:])
			if x+w > width || y+h > height {
				c.Close(4003, "relay_ended")
				return
			}
			if g.corrupt {
				h-- // leave one row of the request uncovered
			}
			msg := []byte{2, 0, 0, 0, 1} // a Bell first, then the update
			if g.colourMap {
				msg = []byte{1, 0, 0, 0, 0, 0, 0, 0, 1}
			}
			if g.rectOutside {
				msg[4] = 2
				outside := make([]byte, 12)
				binary.BigEndian.PutUint16(outside[0:], width-1)
				binary.BigEndian.PutUint16(outside[4:], 2)
				binary.BigEndian.PutUint16(outside[6:], 1)
				msg = append(append(msg, outside...), make([]byte, 8)...)
			}
			rect := make([]byte, 12)
			binary.BigEndian.PutUint16(rect[0:], x)
			binary.BigEndian.PutUint16(rect[2:], y)
			binary.BigEndian.PutUint16(rect[4:], w)
			binary.BigEndian.PutUint16(rect[6:], h)
			if g.badEncoding {
				rect[11] = 7
			}
			if g.textFrame {
				if c.Write(ctx, websocket.MessageText, []byte{2}) != nil {
					return
				}
				msg = msg[1:]
			}
			if g.overlap {
				// Two copies of the left half: as many pixels as the request,
				// but the right half is never covered.
				binary.BigEndian.PutUint16(rect[4:], w/2)
				msg[len(msg)-1] = 2
				for range 2 {
					msg = append(msg, rect...)
					msg = append(msg, make([]byte, int(w/2)*int(h)*4)...)
				}
				if _, err := conn.Write(msg); err != nil {
					return
				}
				continue
			}
			msg = append(msg, rect...)
			msg = append(msg, make([]byte, int(w)*int(h)*4)...)
			if _, err := conn.Write(msg); err != nil {
				return
			}
		default:
			c.Close(4003, "relay_ended")
			return
		}
	}
}

func readFull(r io.Reader, b []byte) bool {
	_, err := io.ReadFull(r, b)
	return err == nil
}

func (g *fakeGateway) serveFile(ctx context.Context, c *websocket.Conn, id string) {
	g.mu.Lock()
	x := g.xfers[id]
	g.mu.Unlock()
	if x == nil || x.t.Command == nil {
		c.Close(4422, "session_unavailable")
		return
	}
	if g.fault(c, "file") {
		return
	}
	conn := websocket.NetConn(ctx, c, websocket.MessageBinary)
	status := fs.Status{Command: *x.t.Command, Descriptor: x.t.Descriptor}
	if x.t.Input.Action == "put" {
		var got bytes.Buffer
		if fs.ReceivePayload(&got, conn, *x.t.Descriptor) != nil {
			c.Close(4002, "invalid_message")
			return
		}
		g.mu.Lock()
		x.content = got.Bytes()
		if g.corrupt {
			x.content = append([]byte(nil), x.content...)
			x.content[0] ^= 1
		}
		x.t.Phase = "prepared"
		g.mu.Unlock()
		status.State = "prepared"
		if g.putReceipt {
			dh, _ := x.t.Descriptor.SHA256()
			status.Receipt = &fs.Receipt{Version: 2, TransferID: id, CommandSHA256: x.t.Descriptor.CommandSHA256, DescriptorSHA256: dh, State: "committed", CompletedAt: time.Now().UTC()}
		}
		if g.putStreamed {
			status.State = "streamed"
		}
	} else {
		if fs.SendPayload(conn, bytes.NewReader(x.content), *x.t.Descriptor) != nil {
			return
		}
		h, _ := x.t.Command.SHA256()
		dh, _ := x.t.Descriptor.SHA256()
		status.State, status.Receipt = "streamed", &fs.Receipt{Version: 2, TransferID: id, CommandSHA256: h, DescriptorSHA256: dh, State: "streamed", CompletedAt: time.Now().UTC()}
		if g.badReceipt {
			status.Receipt.DescriptorSHA256 = strings.Repeat("a", 64)
		}
		if g.noReceipt {
			status.Receipt = nil
		}
	}
	if g.skewDesc {
		d := *status.Descriptor
		d.Size++
		status.Descriptor = &d
	}
	if g.skewStatus {
		status.Command.IssuedAt = status.Command.IssuedAt.Add(-time.Second)
	}
	if fs.WriteMetadata(conn, status) != nil {
		return
	}
	if g.extraData {
		conn.Write([]byte{0})
	}
	end := closeSpec{4000, "session_ended"}
	if g.endClose != nil {
		end = *g.endClose
	}
	c.Close(end.code, end.reason)
}
