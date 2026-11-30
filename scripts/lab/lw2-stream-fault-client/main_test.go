package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const (
	project = "0123456789abcdef0123456789abcdef"
	machine = "fedcba9876543210fedcba9876543210"
	epochA  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func args(extra ...string) []string {
	return append([]string{"--origin", "https://127.0.0.1:18443", "--ca-file", "/x/ca.pem", "--state-dir", "/x/state", "--project", project, "--machine", machine}, extra...)
}

func TestParseAcceptsOnlyExactModeShapes(t *testing.T) {
	good := [][]string{
		args("--mode", "b1-probe", "--run", "lw2-run-0001", "--deadline", "180s", "--interval", "16s"),
		args("--mode", "l3-send", "--run", "lw2-run-0001"),
		args("--mode", "u1", "--run", "lw2-run-0001"),
		args("--mode", "l3-replay", "--run", "lw2-run-0001", "--terminal", project, "--epoch", epochA, "--marker", "/tmp/lw2-l3-"+machine, "--sequence", "3"),
		args("--mode", "j2-stage", "--request", project, "--input", "/x/in", "--name", "lw2-j2-0123456789abcdef"),
		args("--mode", "j2-commit", "--transfer", project),
		args("--mode", "j2-status", "--transfer", project),
		args("--mode", "j2-release", "--transfer", project),
	}
	for _, a := range good {
		if _, e := parse(a); e != nil {
			t.Fatalf("refused %v", a)
		}
	}
	bad := [][]string{
		args("--mode", "b1-probe", "--run", "lw2-run-0001", "--deadline", "180s", "--interval", "15s"),
		args("--mode", "b1-probe", "--run", "lw2-run-0001", "--deadline", "301s", "--interval", "16s"),
		args("--mode", "b1-probe", "--run", "lw2-run-0001", "--deadline", "180s", "--interval", "16s", "--terminal", project),
		args("--mode", "l3-send", "--run", "LW2"),
		args("--mode", "l3-send", "--run", "lw2-run-0001", "--sequence", "2"),
		args("--mode", "u1", "--run", "lw2-run-0001", "--deadline", "40s"),
		args("--mode", "l3-replay", "--run", "lw2-run-0001", "--terminal", project, "--epoch", epochA, "--marker", "/tmp/other", "--sequence", "3"),
		args("--mode", "l3-replay", "--run", "lw2-run-0001", "--terminal", project, "--epoch", epochA, "--marker", "/tmp/lw2-l3-"+machine, "--sequence", "0"),
		args("--mode", "j2-stage", "--request", "short", "--input", "/x/in", "--name", "lw2-j2-0123456789abcdef"),
		args("--mode", "j2-stage", "--request", project, "--input", "/x/in", "--name", "../etc"),
		args("--mode", "j2-commit", "--transfer", project, "--name", "lw2-j2-0123456789abcdef"),
		args("--mode", "j2-release", "--transfer", "short"),
		args("--mode", "j2-release", "--transfer", project, "--input", "/x/in"),
		args("--mode", "other"),
		append(args("--mode", "u1", "--run", "lw2-run-0001"), "stray"),
		{"--mode", "u1", "--run", "lw2-run-0001", "--origin", "https://example.com:443", "--ca-file", "/x", "--state-dir", "/x", "--project", project, "--machine", machine},
		{"--mode", "u1", "--run", "lw2-run-0001", "--origin", "https://127.0.0.1:18443", "--ca-file", "/x", "--state-dir", "/x", "--project", "x", "--machine", machine},
	}
	for _, a := range bad {
		if _, e := parse(a); e == nil {
			t.Fatalf("accepted %v", a)
		}
	}
}

func TestOriginMustBeLiteralLoopbackHTTPSWithPort(t *testing.T) {
	for _, o := range []string{"https://127.0.0.1:18443", "https://[::1]:8443"} {
		if validOrigin(o) != nil {
			t.Fatal(o)
		}
	}
	for _, o := range []string{"http://127.0.0.1:18443", "https://127.0.0.1", "https://localhost:18443", "https://10.0.0.1:18443", "https://127.0.0.1:18443/", "https://u@127.0.0.1:18443", "https://127.0.0.1:18443?x"} {
		if validOrigin(o) == nil {
			t.Fatal(o)
		}
	}
}

func TestSessionDecodingIsStrict(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	ok := `{"version":1,"origin":"https://127.0.0.1:18443","user_id":"` + project + `","cookie":"c","csrf":"x","expires_at":"2026-12-01T00:00:00Z"}`
	if _, e := decodeSession([]byte(ok), "https://127.0.0.1:18443", now); e != nil {
		t.Fatal(e)
	}
	for _, b := range []string{
		strings.Replace(ok, `"version":1`, `"version":2`, 1),
		strings.Replace(ok, `"cookie":"c"`, `"cookie":""`, 1),
		strings.Replace(ok, `}`, `,"extra":1}`, 1),
		ok + ok,
		strings.Replace(ok, "2026-12-01", "2026-11-29", 1),
	} {
		if _, e := decodeSession([]byte(b), "https://127.0.0.1:18443", now); e == nil {
			t.Fatal(b)
		}
	}
	if _, e := decodeSession([]byte(ok), "https://127.0.0.1:8443", now); e == nil {
		t.Fatal("origin mismatch accepted")
	}
}

func TestProtectedRejectsPublicAndLinkedFiles(t *testing.T) {
	base, e := os.MkdirTemp(os.Getenv("HOME"), ".lw2-client-test-")
	if e != nil {
		t.Skip("no private HOME")
	}
	defer os.RemoveAll(base)
	os.Chmod(base, 0700)
	p := filepath.Join(base, "f")
	os.WriteFile(p, []byte("data"), 0600)
	if _, e = protected(p, 16); e != nil {
		t.Skip("trusted private ancestor unavailable")
	}
	if _, e = protected(p, 3); e == nil {
		t.Fatal("oversize accepted")
	}
	os.Chmod(p, 0644)
	if _, e = protected(p, 16); e == nil {
		t.Fatal("public accepted")
	}
	os.Chmod(p, 0600)
	os.Link(p, p+".2")
	if _, e = protected(p, 16); e == nil {
		t.Fatal("linked accepted")
	}
}

func TestRecoverySequence(t *testing.T) {
	cases := []struct {
		next, pending uint64
		want          bool
	}{{5, 5, true}, {6, 5, true}, {4, 5, false}, {7, 5, false}, {1, 0, false}, {1 << 53, 1 << 53, false}}
	for _, c := range cases {
		if recoverySequence(c.next, c.pending) != c.want {
			t.Fatal(c)
		}
	}
}

func TestDesktopOutcomeNamesOnlyTheTypedBusyAsBusy(t *testing.T) {
	read := errors.New("read")
	if desktopOutcome(true, closed{}, nil) != outAttached || desktopOutcome(false, closed{Code: 4409, Reason: "attachment_busy"}, read) != outBusy {
		t.Fatal("typed outcomes")
	}
	if desktopOutcome(false, closed{Code: 4409, Reason: "other"}, read) != outClosed || desktopOutcome(false, closed{Code: 4403, Reason: "revoked"}, read) != outClosed {
		t.Fatal("other closes are not busy")
	}
	if desktopOutcome(false, closed{}, read) != outNoAnswer || desktopOutcome(false, closed{}, nil) != outTransport {
		t.Fatal("no close")
	}
}

func TestClassifyKeepsOnlyTypedReasons(t *testing.T) {
	k := classify(websocket.CloseError{Code: 4409, Reason: "attachment_busy"}, nil)
	if k.Code != 4409 || k.Reason != "attachment_busy" {
		t.Fatal(k)
	}
	k = classify(websocket.CloseError{Code: 4000, Reason: "Secret Text /path"}, nil)
	if k.Code != 4000 || k.Reason != "" {
		t.Fatal(k)
	}
	k = classify(errors.New("x"), &http.Response{StatusCode: 403})
	if k.HTTP != 403 || k.Code != 0 {
		t.Fatal(k)
	}
}

func TestFailureTokensCarryNoServerText(t *testing.T) {
	if failure(&apiError{Status: 403, Code: "terminal_denied"}) != "api_refused" || failure(fail("marker_absent")) != "marker_absent" || failure(errors.New("secret cookie=abc")) != "transport_failed" || failure(errInvalid) != "invalid_input" {
		t.Fatal("failure tokens")
	}
}

func TestMutationAndFillAreFixed(t *testing.T) {
	if string(l3Mutation("/tmp/lw2-l3-"+project)) != "printf x >> /tmp/lw2-l3-"+project+"\n" {
		t.Fatal("mutation bytes changed")
	}
	f := u1Fill()
	if len(f) != 4096 || strings.Trim(string(f), "z") != "" {
		t.Fatal("fill must be inert and exactly MaxInputBytes")
	}
}

// ---- fake gateway: the control plane and guest PTY semantics the client relies on ----

type fakeTerm struct {
	id, epoch string
	sequence  uint64
	lastHash  [32]byte
	last      map[string]any
	output    []byte
	raw       bool
	buffered  int
	markers   map[string]int
	closed    bool
}

type fakeGW struct {
	t           *testing.T
	mu          sync.Mutex
	terms       map[string]*fakeTerm
	busy        int    // attaches still refused 4409 (terminal and desktop)
	dropPending bool   // L3: lose the mutation before the guest (gateway never forwards it)
	reexecute   bool   // a broken guest that executes an exact retry again
	fillLimit   int    // U1: accepted fill frames before the write blocks
	leakLease   bool   // a gateway that forwards the writer lease
	reattachAs  string // a reattach that opens another session ("session") or epoch ("epoch")
	replayAs    string // L3: the exact replay's answer status instead of the recorded one
	blockedAs   string // U1: the blocked write's answer status instead of "unknown"
	unknownSeq  bool   // U1: an UNKNOWN that leaves its sequence unconsumed
	unknownEp   string // U1: the epoch the UNKNOWN answer names
	attaches    int
	desktops    map[string]bool
	tickets     int
	revoked     int
}

func newFake(t *testing.T) (*fakeGW, *client, func()) {
	g := &fakeGW{t: t, terms: map[string]*fakeTerm{}, desktops: map[string]bool{}, fillLimit: 17}
	ts := httptest.NewUnstartedServer(g)
	ts.StartTLS()
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	s := session{Version: 1, Origin: ts.URL, UserID: project, Cookie: "private-cookie", CSRF: "private-csrf", ExpiresAt: time.Now().Add(time.Hour)}
	return g, newClient(ts.URL, s, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}), ts.Close
}

func (g *fakeGW) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c, e := r.Cookie(cookieName); e != nil || c.Value != "private-cookie" || (r.Method != "GET" && r.Header.Get("X-CSRF-Token") != "private-csrf" && !strings.HasSuffix(r.URL.Path, "/attach")) {
		w.WriteHeader(401)
		return
	}
	base := "/v1/projects/" + project + "/machines/" + machine
	p := strings.TrimPrefix(r.URL.Path, base)
	g.mu.Lock()
	defer g.mu.Unlock()
	reply := func(code int, v any) { w.WriteHeader(code); json.NewEncoder(w).Encode(v) }
	switch {
	case p == "/terminals" && r.Method == "POST":
		id := strings.Repeat(strconv.Itoa(len(g.terms)+1), 32)[:32]
		g.terms[id] = &fakeTerm{id: id, epoch: epochA, markers: map[string]int{}}
		reply(202, map[string]any{"terminal": map[string]string{"id": id}})
	case strings.HasPrefix(p, "/terminals/") && strings.HasSuffix(p, "/tickets"):
		g.tickets++
		reply(201, map[string]string{"ticket": "private-ticket"})
	case strings.HasPrefix(p, "/terminals/") && strings.HasSuffix(p, "/attach"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/terminals/"), "/attach")
		g.mu.Unlock()
		g.terminal(w, r, id)
		g.mu.Lock()
	case p == "/desktops" && r.Method == "POST":
		g.desktops["d"] = true
		reply(202, map[string]any{"desktop": map[string]string{"id": machine}})
	case p == "/desktops/"+machine+"/tickets":
		g.tickets++
		reply(201, map[string]string{"ticket": "private-ticket"})
	case p == "/desktops/"+machine+"/attach":
		g.mu.Unlock()
		g.desktop(w, r)
		g.mu.Lock()
	case p == "/desktops/"+machine && r.Method == "DELETE":
		g.revoked++
		reply(200, map[string]string{"id": machine})
	default:
		reply(404, map[string]string{"error": "not_found"})
	}
}

func (g *fakeGW) accept(w http.ResponseWriter, r *http.Request, protocol string) *websocket.Conn {
	c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol}})
	if e != nil {
		return nil
	}
	_, b, e := c.Read(r.Context())
	if e != nil || !bytes.Contains(b, []byte("private-ticket")) {
		c.Close(4401, "unauthorized")
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.busy > 0 {
		g.busy--
		c.Close(4409, "attachment_busy")
		return nil
	}
	return c
}

func (g *fakeGW) desktop(w http.ResponseWriter, r *http.Request) {
	c := g.accept(w, r, desktopProtocol)
	if c == nil {
		return
	}
	c.Write(r.Context(), websocket.MessageBinary, []byte("RFB 003.008\n"))
	c.Read(r.Context())
	c.CloseNow()
}

func (g *fakeGW) terminal(w http.ResponseWriter, r *http.Request, id string) {
	c := g.accept(w, r, terminalProtocol)
	if c == nil {
		return
	}
	defer c.CloseNow()
	g.mu.Lock()
	s := g.terms[id]
	opened := map[string]any{"status": "running", "session_id": s.id, "agent_epoch": s.epoch, "next_sequence": s.sequence + 1, "next_offset": len(s.output), "first_offset": 0}
	g.attaches++
	if g.attaches > 1 && g.reattachAs == "session" {
		opened["session_id"] = strings.Repeat("9", 32)
	}
	if g.attaches > 1 && g.reattachAs == "epoch" {
		opened["agent_epoch"] = strings.Repeat("b", 32)
	}
	if g.leakLease {
		opened["writer_lease"] = "private-lease"
	}
	g.mu.Unlock()
	write := func(v any) { b, _ := json.Marshal(v); c.Write(context.Background(), websocket.MessageText, b) }
	write(opened)
	for {
		_, b, e := c.Read(r.Context())
		if e != nil {
			return
		}
		var f terminalFrameT
		json.Unmarshal(b, &f)
		g.mu.Lock()
		res, end := g.guest(s, f, b)
		g.mu.Unlock()
		if res != nil {
			write(res)
		}
		if end != 0 {
			reason := map[websocket.StatusCode]string{4422: "session_unavailable", 4000: "session_ended"}[end]
			c.Close(end, reason)
			return
		}
	}
}

type terminalFrameT struct {
	Op       string `json:"op"`
	Cursor   uint64 `json:"cursor"`
	MaxBytes int    `json:"max_bytes"`
	Sequence uint64 `json:"sequence"`
	Data     []byte `json:"data"`
}

var markerArg = regexp.MustCompile(`(/tmp/lw2-l3-[0-9a-f]{32})`)

// guest models internal/guestprotocol/pty_linux.go for input/read/close plus a
// tiny shell, and the gateway's close after an UNKNOWN or a close.
func (g *fakeGW) guest(s *fakeTerm, f terminalFrameT, raw []byte) (map[string]any, websocket.StatusCode) {
	base := map[string]any{"session_id": s.id, "agent_epoch": s.epoch, "first_offset": 0}
	with := func(kv ...any) map[string]any {
		out := map[string]any{}
		for k, v := range base {
			out[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i].(string)] = kv[i+1]
		}
		return out
	}
	switch f.Op {
	case "read":
		data := s.output[f.Cursor:]
		return with("status", "running", "data", data, "next_offset", uint64(len(s.output)), "next_sequence", s.sequence+1), 0
	case "close":
		s.closed = true
		return with("status", "closed"), 4000
	case "input":
		h := sha256.Sum256(append(strconv.AppendUint(nil, f.Sequence, 10), f.Data...))
		if f.Sequence == s.sequence && s.sequence > 0 && h == s.lastHash && !g.reexecute {
			if s.last["status"] == "unknown" {
				return s.last, 4422
			}
			if g.replayAs != "" {
				return with("status", g.replayAs, "error_code", "conflict"), 0
			}
			return s.last, 0
		}
		if f.Sequence != s.sequence+1 && !(g.reexecute && f.Sequence == s.sequence) {
			return with("status", "rejected", "error_code", "sequence_gap"), 0
		}
		if g.dropPending && strings.HasPrefix(string(f.Data), "printf x >> ") {
			g.dropPending = false
			return nil, 0
		}
		s.sequence, s.lastHash = f.Sequence, h
		text := string(f.Data)
		if s.raw {
			s.buffered++
			if s.buffered > g.fillLimit {
				if g.blockedAs != "" {
					return with("status", g.blockedAs, "error_code", "busy"), 0
				}
				if g.unknownSeq {
					s.sequence--
				}
				s.last = with("status", "unknown", "error_code", "outcome_unknown")
				if g.unknownEp != "" {
					s.last["agent_epoch"] = g.unknownEp
				}
				return s.last, 4422
			}
		} else if strings.Contains(text, `\114\063\122`) {
			s.output = append(s.output, "L3R\r\n"...)
		} else if strings.Contains(text, `\125\061\122`) {
			s.output = append(s.output, "U1R\n"...)
			s.raw = true
		} else if strings.HasPrefix(text, "printf x >> ") {
			s.markers[markerArg.FindString(text)]++
		} else if strings.Contains(text, `\114\063\103\075`) {
			s.output = append(s.output, ("L3C=" + strconv.Itoa(s.markers[markerArg.FindString(text)]) + "\r\n")...)
		}
		s.last = with("status", "running", "next_sequence", s.sequence+1)
		return s.last, 0
	}
	return with("status", "rejected", "error_code", "invalid_request"), 0
}

func stages(t *testing.T, b *bytes.Buffer) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		var v map[string]any
		if json.Unmarshal([]byte(line), &v) != nil {
			t.Fatalf("not JSON: %q", line)
		}
		out = append(out, v)
	}
	if strings.Contains(b.String(), "private-") {
		t.Fatal("a cookie, CSRF token or ticket was printed")
	}
	return out
}

func opts(c *client, mode string) options {
	return options{mode: mode, origin: c.origin, project: project, machine: machine, run: "lw2-run-0001", deadline: 180 * time.Second, interval: 16 * time.Second}
}

// syncBuf is a bytes.Buffer safe for one writer goroutine and a polling reader.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func sent(t *testing.T, g *fakeGW, c *client) (map[string]any, *syncBuf) {
	var out syncBuf
	stdin, closeIn := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- l3Send(context.Background(), c, opts(c, "l3-send"), &out, stdin) }()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "input_sent_unacknowledged") {
		if time.Now().After(deadline) {
			t.Fatal("send stage absent")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	closeIn.Close()
	if e := <-done; failure(e) != "stdin_closed_before_kill" {
		t.Fatal(failure(e))
	}
	b := bytes.NewBufferString(out.String())
	s := stages(t, b)
	return s[len(s)-1], &out
}

func replayOptions(c *client, pending map[string]any) options {
	o := opts(c, "l3-replay")
	o.terminal, o.epoch, o.marker, o.sequence = pending["terminal_id"].(string), pending["agent_epoch"].(string), pending["marker"].(string), uint64(pending["sequence"].(float64))
	return o
}

func runL3(t *testing.T, g *fakeGW, c *client) []map[string]any {
	pending, _ := sent(t, g, c)
	var replay bytes.Buffer
	if e := l3Replay(context.Background(), c, replayOptions(c, pending), &replay); e != nil {
		t.Fatal(failure(e))
	}
	return stages(t, &replay)
}

func TestL3LostResponseIsReplayedExactlyOnce(t *testing.T) {
	g, c, stop := newFake(t)
	defer stop()
	s := runL3(t, g, c)
	if s[0]["executed_before_replay"] != true || s[1]["outcome"] != "replayed" || s[1]["marker_count"] != float64(1) || s[1]["terminal_status"] != "closed" {
		t.Fatal(s)
	}
	if k := s[1]["close"].(map[string]any); k["close_code"] != float64(4000) || k["close_reason"] != "session_ended" {
		t.Fatal(k)
	}
}

func TestL3MutationLostBeforeTheGuestRunsOnceOnReplay(t *testing.T) {
	g, c, stop := newFake(t)
	defer stop()
	g.dropPending = true
	s := runL3(t, g, c)
	if s[0]["executed_before_replay"] != false || s[1]["marker_count"] != float64(1) {
		t.Fatal(s)
	}
}

func TestL3ReportsADoubleExecution(t *testing.T) {
	g, c, stop := newFake(t)
	defer stop()
	g.reexecute = true
	s := runL3(t, g, c)
	if s[1]["marker_count"] != float64(2) {
		t.Fatal(s)
	}
}

func TestL3ReattachRetriesOneBusyRefusal(t *testing.T) {
	g, c, stop := newFake(t)
	defer stop()
	pending, _ := sent(t, g, c)
	o := replayOptions(c, pending)
	g.setBusy(1)
	var replay bytes.Buffer
	if e := l3Replay(context.Background(), c, o, &replay); e != nil {
		t.Fatal(failure(e))
	}
	if r := stages(t, &replay); r[0]["busy_retries"] != float64(1) {
		t.Fatal(r)
	}
	g.setBusy(2)
	o.sequence++
	if e := l3Replay(context.Background(), c, o, &bytes.Buffer{}); failure(e) != "attach_closed" {
		t.Fatal("a second busy refusal must stop, got", failure(e))
	}
}

func TestU1ReachesUnknownAndTheRetryIsNotRewritten(t *testing.T) {
	g, c, stop := newFake(t)
	defer stop()
	var out bytes.Buffer
	if e := u1(context.Background(), c, opts(c, "u1"), &out); e != nil {
		t.Fatal(failure(e), out.String())
	}
	s := stages(t, &out)
	byStage := map[string]map[string]any{}
	for _, v := range s {
		byStage[v["stage"].(string)] = v
	}
	a := byStage["unknown_answered"]
	if a["frames_accepted"] != float64(17) || a["status"] != "unknown" || a["error_code"] != "outcome_unknown" || a["same_session"] != true || a["same_epoch"] != true {
		t.Fatal(a)
	}
	if k := a["close"].(map[string]any); k["close_code"] != float64(4422) || k["close_reason"] != "session_unavailable" {
		t.Fatal(k)
	}
	if r := byStage["reattached"]; r["sequence_consumed"] != true || r["same_session"] != true || r["same_epoch"] != true || r["status"] != "running" {
		t.Fatal(r)
	}
	if r := byStage["retry_answered"]; r["status"] != "unknown" || r["error_code"] != "outcome_unknown" || r["close"].(map[string]any)["close_code"] != float64(4422) {
		t.Fatal(r)
	}
	if r := byStage["u1_closed"]; r["terminal_status"] != "closed" || r["close"].(map[string]any)["close_code"] != float64(4000) {
		t.Fatal(r)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.terms {
		if s.raw && s.buffered != g.fillLimit+1 {
			t.Fatal("the retry reached the guest as a new write:", s.buffered)
		}
	}
}

func TestL3RefusesALeakedLeaseAReplacedSessionAndAnUnacknowledgedReplay(t *testing.T) {
	for _, c := range []struct {
		set  func(*fakeGW)
		want string
	}{
		{func(g *fakeGW) { g.reattachAs = "session" }, "original_identity_not_recovered"},
		{func(g *fakeGW) { g.reattachAs = "epoch" }, "original_identity_not_recovered"},
		{func(g *fakeGW) { g.replayAs = "rejected" }, "replay_not_acknowledged"},
		{func(g *fakeGW) { g.leakLease = true }, "writer_lease_exposed"},
	} {
		g, cl, stop := newFake(t)
		pending, _ := sent(t, g, cl)
		g.mu.Lock()
		c.set(g)
		g.mu.Unlock()
		e := l3Replay(context.Background(), cl, replayOptions(cl, pending), &bytes.Buffer{})
		stop()
		if failure(e) != c.want {
			t.Fatal(c.want, failure(e))
		}
	}
}

func u1Stages(t *testing.T, set func(*fakeGW)) (map[string]map[string]any, error) {
	g, c, stop := newFake(t)
	defer stop()
	set(g)
	var out bytes.Buffer
	e := u1(context.Background(), c, opts(c, "u1"), &out)
	byStage := map[string]map[string]any{}
	for _, v := range stages(t, &out) {
		byStage[v["stage"].(string)] = v
	}
	return byStage, e
}

func TestU1RecordsWhatDiffers(t *testing.T) {
	s, e := u1Stages(t, func(g *fakeGW) { g.blockedAs = "rejected" })
	if failure(e) != "unexpected_fill_answer" || s["unexpected_fill_answer"]["status"] != "rejected" {
		t.Fatal(failure(e), s)
	}
	s, _ = u1Stages(t, func(g *fakeGW) { g.unknownSeq = true })
	if s["reattached"]["sequence_consumed"] != false {
		t.Fatal(s["reattached"])
	}
	s, _ = u1Stages(t, func(g *fakeGW) { g.unknownEp = strings.Repeat("c", 32) })
	if s["unknown_answered"]["same_epoch"] != false || s["unknown_answered"]["same_session"] != true {
		t.Fatal(s["unknown_answered"])
	}
	s, _ = u1Stages(t, func(g *fakeGW) { g.reattachAs = "epoch" })
	if s["reattached"]["same_epoch"] != false || s["reattached"]["same_session"] != true {
		t.Fatal(s["reattached"])
	}
}

func TestU1StopsWhenTheWriteNeverBlocks(t *testing.T) {
	g, c, stop := newFake(t)
	defer stop()
	g.fillLimit = 1 << 20
	if e := u1(context.Background(), c, opts(c, "u1"), &bytes.Buffer{}); failure(e) != "unknown_not_reached" {
		t.Fatal(failure(e))
	}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time        { return c.t }
func (c *clock) sleep(d time.Duration) { c.t = c.t.Add(d) }
func (g *fakeGW) setBusy(n int)        { g.mu.Lock(); g.busy = n; g.mu.Unlock() }
func (g *fakeGW) counts() (int, int)   { g.mu.Lock(); defer g.mu.Unlock(); return g.tickets, g.revoked }

func TestB1ProbeRecordsBusyThenAttachAndRevokes(t *testing.T) {
	g, c, stop := newFake(t)
	defer stop()
	g.setBusy(3)
	k := &clock{t: time.Unix(1000, 0)}
	var out bytes.Buffer
	if e := probeDesktop(context.Background(), c, opts(c, "b1-probe"), &out, k.now, k.sleep); e != nil {
		t.Fatal(failure(e))
	}
	s := stages(t, &out)
	var outcomes []string
	for _, v := range s {
		if v["stage"] == "attempt" {
			outcomes = append(outcomes, v["outcome"].(string))
		}
	}
	if strings.Join(outcomes, ",") != "busy,busy,busy,attached" {
		t.Fatal(outcomes)
	}
	if last := s[len(s)-1]; last["attached"] != true || last["probe_session_revoked"] != true || last["attempts"] != float64(4) {
		t.Fatal(last)
	}
	if s[2]["after_start_ms"] != float64(16000) {
		t.Fatal("interval not kept", s[2])
	}
	if tickets, revoked := g.counts(); tickets != 4 || revoked != 1 {
		t.Fatal(tickets, revoked)
	}
}

func TestB1ProbeEndsAtTheDeadline(t *testing.T) {
	g, c, stop := newFake(t)
	defer stop()
	g.setBusy(1000)
	k := &clock{t: time.Unix(1000, 0)}
	var out bytes.Buffer
	o := opts(c, "b1-probe")
	o.deadline = 60 * time.Second
	probeDesktop(context.Background(), c, o, &out, k.now, k.sleep)
	s := stages(t, &out)
	if last := s[len(s)-1]; last["attached"] != false || last["attempts"] != float64(4) || last["probe_session_revoked"] != true {
		t.Fatal(last)
	}
}
