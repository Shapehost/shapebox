package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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

func repo(t *testing.T, path string) string {
	t.Helper()
	b, e := os.ReadFile(filepath.Join("..", "..", "..", path))
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

// The reader's table is exactly the gateway's typed close set (#473), in the
// gateway's documentation order, the dashboard's code map and the operator
// table.
func TestContractIsTheGatewayCloseSet(t *testing.T) {
	src := repo(t, "internal/httpapi/stream_close.go")
	vars := map[string][2]string{}
	for _, m := range regexp.MustCompile(`(close[A-Za-z]+)\s*=\s*streamClose\{(\d+|websocket\.StatusGoingAway), "([a-z_]+)"\}`).FindAllStringSubmatch(src, -1) {
		code := m[2]
		if code == "websocket.StatusGoingAway" {
			code = "1001"
		}
		vars[m[1]] = [2]string{code, m[3]}
	}
	list := regexp.MustCompile(`(?s)var streamCloseReasons = \[\]streamClose\{(.*?)\n\}`).FindStringSubmatch(src)
	if list == nil {
		t.Fatal("streamCloseReasons not found")
	}
	var order [][2]string
	for _, name := range regexp.MustCompile(`close[A-Za-z]+`).FindAllString(list[1], -1) {
		v, ok := vars[name]
		if !ok {
			t.Fatalf("%s has no literal", name)
		}
		order = append(order, v)
	}
	if len(order) != 16 || len(contract) != len(order) {
		t.Fatalf("gateway has %d reasons, reader %d", len(order), len(contract))
	}
	for i, c := range contract {
		if strconv.Itoa(c.Code) != order[i][0] || c.Reason != order[i][1] {
			t.Fatalf("row %d: reader %d %s, gateway %s %s", i, c.Code, c.Reason, order[i][0], order[i][1])
		}
	}
	js := regexp.MustCompile(`STREAM_CLOSE_CODES = Object\.freeze\(\{([^}]*)\}\)`).FindStringSubmatch(repo(t, "internal/httpapi/terminal_controller.js"))
	if js == nil {
		t.Fatal("dashboard code map not found")
	}
	seen := 0
	for _, kv := range strings.Split(js[1], ",") {
		parts := strings.Split(kv, ":")
		c, ok := lookup(parts[0])
		if !ok || strconv.Itoa(c.Code) != parts[1] {
			t.Fatalf("dashboard pair %s differs", kv)
		}
		seen++
	}
	if seen != len(contract) {
		t.Fatalf("dashboard maps %d reasons", seen)
	}
	doc := repo(t, "docs/operator/stream-close-reasons.md")
	for _, c := range contract {
		row := "| " + strconv.Itoa(c.Code) + " | `" + c.Reason + "` |"
		if !strings.Contains(doc, row) {
			t.Fatalf("operator table lacks %s", row)
		}
		retried := strings.Contains(doc, row+" Another attachment")
		if retried != (c.Retry == "once") {
			t.Fatalf("%s: dashboard retry rule differs", c.Reason)
		}
	}
}

// Every close code of the contract parses as typed only with its own reason.
func TestClassifyEachCloseCode(t *testing.T) {
	for _, c := range contract {
		o := classify(c.Code, c.Reason)
		if o.Class != "typed" || o.Code != c.Code || o.Reason != c.Reason || o.Retry != c.Retry || !expect(o, c.Reason) {
			t.Fatalf("%d %s parsed as %+v", c.Code, c.Reason, o)
		}
		for _, other := range contract {
			if other.Reason == c.Reason {
				continue
			}
			if expect(o, other.Reason) {
				t.Fatalf("%d %s accepted as %s", c.Code, c.Reason, other.Reason)
			}
			if m := classify(c.Code, other.Reason); m.Class != "mismatch" || expect(m, c.Reason) || expect(m, other.Reason) {
				t.Fatalf("%d with %s parsed as %+v", c.Code, other.Reason, m)
			}
		}
		if m := classify(c.Code, ""); m.Class != "mismatch" || m.Reason != "" || expect(m, c.Reason) {
			t.Fatalf("%d without a reason parsed as %+v", c.Code, m)
		}
		if m := classify(1000, c.Reason); m.Class != "mismatch" || expect(m, c.Reason) {
			t.Fatalf("1000 %s parsed as %+v", c.Reason, m)
		}
	}
	for _, tc := range []struct {
		code   int
		reason string
		want   closeObservation
	}{
		{-1, "", closeObservation{Code: 1006, Class: "no_frame"}},
		{1006, "", closeObservation{Code: 1006, Class: "no_frame"}},
		{1000, "", closeObservation{Code: 1000, Class: "untyped"}},
		{1009, "", closeObservation{Code: 1009, Class: "untyped"}},
		{4999, "", closeObservation{Code: 4999, Class: "untyped"}},
		{4410, "ticket-expired", closeObservation{Code: 4410, Reason: "unrecognized", Class: "mismatch"}},
		{4000, "cookie=private", closeObservation{Code: 4000, Reason: "unrecognized", Class: "mismatch"}},
		{1000, "cookie=private", closeObservation{Code: 1000, Reason: "unrecognized", Class: "untyped"}},
	} {
		if got := classify(tc.code, tc.reason); got != tc.want {
			t.Fatalf("%d %q parsed as %+v, want %+v", tc.code, tc.reason, got, tc.want)
		}
	}
	if expect(closeObservation{Code: 4410, Reason: "ticket_expired", Class: "mismatch"}, "ticket_expired") {
		t.Fatal("an untyped observation accepted")
	}
	if expect(closeObservation{Code: 4410, Reason: "ticket_expired", Class: "typed"}, "no_such_reason") {
		t.Fatal("unknown expectation accepted")
	}
}

func TestObserveCloseReadsTheFrame(t *testing.T) {
	if o := observeClose(nil); o.Class != "none" {
		t.Fatal(o)
	}
	if o := observeClose(errors.New("EOF")); o.Class != "no_frame" || o.Code != 1006 {
		t.Fatal(o)
	}
	wrapped := errors.Join(errors.New("read"), websocket.CloseError{Code: 4422, Reason: "session_unavailable"})
	if o := observeClose(wrapped); !expect(o, "session_unavailable") {
		t.Fatal(o)
	}
}

func goodEnv() map[string]string {
	return map[string]string{"CASE": "T1-terminal", "RUN": "lw2-20261201-t1a", "ORIGIN": "https://127.0.0.1:18443", "CA_FILE": "/private/ca.pem", "STATE_DIR": "/private/operator", "PROJECT": strings.Repeat("a", 32), "MACHINE": strings.Repeat("b", 32), "GENERATION": "2", "RECEIPT_DIR": "/private/evidence/T1", "LAB_CONFIRM": "--lab-confirm=T1-terminal:" + strings.Repeat("b", 32) + ":lw2-20261201-t1a"}
}

func TestConfigRefusesEveryMalformedValue(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if _, e := loadConfig(get(goodEnv())); e != nil {
		t.Fatal(e)
	}
	for _, c := range []string{"G1", "T1-desktop"} {
		m := goodEnv()
		m["CASE"], m["LAB_CONFIRM"] = c, "--lab-confirm="+c+":"+m["MACHINE"]+":"+m["RUN"]
		if _, e := loadConfig(get(m)); e != nil {
			t.Fatal(c, e)
		}
	}
	bad := map[string][]string{
		"CASE":        {"", "T1", "T2", "g1", "T1-terminal "},
		"RUN":         {"", "lw7-20261201-a", "lw2-2026121-a", "lw2-20261201-", "lw2-20261201-ABC", "lw2-20261201-abcdefghijklm"},
		"ORIGIN":      {"", "http://127.0.0.1:18443", "https://localhost:18443", "https://10.0.0.1:18443", "https://127.0.0.1", "https://127.0.0.1:18443/", "https://u@127.0.0.1:18443", "https://127.0.0.1:18443?x=1", "https://127.0.0.1:018443", "https://127.0.0.1:99999"},
		"CA_FILE":     {"", "ca.pem", "/private/../ca.pem", "/private/ca.pem/"},
		"STATE_DIR":   {"", "operator", "/private//operator"},
		"RECEIPT_DIR": {"", "evidence", "/a\nb"},
		"PROJECT":     {"", strings.Repeat("A", 32), strings.Repeat("a", 31), "../other"},
		"MACHINE":     {"", strings.Repeat("b", 33), strings.Repeat("g", 32)},
		"GENERATION":  {"", "0", "-1", "02", "2.0", "x"},
		"LAB_CONFIRM": {"", "--lab-confirm", "--lab-confirm=T1-desktop:" + strings.Repeat("b", 32) + ":lw2-20261201-t1a", "--lab-confirm=T1-terminal:" + strings.Repeat("c", 32) + ":lw2-20261201-t1a", "--lab-confirm=T1-terminal:" + strings.Repeat("b", 32) + ":lw2-20261201-t1b", " --lab-confirm=T1-terminal:" + strings.Repeat("b", 32) + ":lw2-20261201-t1a"},
	}
	for name, values := range bad {
		for _, v := range values {
			m := goodEnv()
			m[name] = v
			_, e := loadConfig(get(m))
			if !errors.Is(e, errRefuse) || !strings.Contains(e.Error(), name+" must be") {
				if name == "MACHINE" && e != nil && strings.Contains(e.Error(), "LAB_CONFIRM") {
					t.Fatalf("MACHINE %q refused only through LAB_CONFIRM", v)
				}
				t.Fatalf("%s=%q: %v", name, v, e)
			}
			if len(v) > len("--lab-confirm") && strings.Contains(e.Error(), v) {
				t.Fatalf("%s: refusal echoes the value", name)
			}
		}
	}
}

func TestHoldPastUsesTheServerClock(t *testing.T) {
	date := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var slept time.Duration
	sleep := func(d time.Duration) { slept += d }
	d, e := holdPast(answer{Date: date}, date.Add(60*time.Second), 5*time.Second, sleep)
	if e != nil || d != 66*time.Second || slept != d {
		t.Fatal(d, slept, e)
	}
	if _, e = holdPast(answer{Date: date}, date.Add(-2*time.Second), 0, sleep); e == nil {
		t.Fatal("expiry before issue accepted")
	}
	if _, e = holdPast(answer{}, date, 0, sleep); e == nil {
		t.Fatal("missing Date accepted")
	}
	if _, e = holdPast(answer{Date: date}, date.Add(85*time.Second), 5*time.Second, sleep); e == nil {
		t.Fatal("lifetime above the product bound accepted")
	}
}

// fakeGateway models the dashboard routes the client uses, checks that every
// request is shaped like the browser's, and closes streams as configured.
type fakeGateway struct {
	t   *testing.T
	srv *httptest.Server
	mu  sync.Mutex
	ttl time.Duration
	// replay answers creations as replays; stale is set once the "agent" died.
	replay, stale bool
	// presented answers an expired ticket (default 4410 every time).
	presented         func(n int) (websocket.StatusCode, string)
	reattach          websocket.StatusCode
	reattachReason    string
	staleStatus       string
	tickets           map[string]fakeTicket
	presentations     int
	terminals         map[string]*fakeTerminal
	desktopRevoked    bool
	epoch             string
	createdKeys       []string
	cookieRefusals    int
	ticketsDuringRun  int
	frames            int
	rejectEpoch       string
	rejectCode        string
	reuseEpoch        bool
	desktopGeneration int
}
type fakeTicket struct {
	terminal string
	expires  time.Time
	used     bool
}
type fakeTerminal struct {
	id, epoch string
	fresh     bool
	sequence  uint64
	out       []byte
	closed    bool
}

const fakeUser = "cccccccccccccccccccccccccccccccc"

func newFake(t *testing.T) *fakeGateway {
	g := &fakeGateway{t: t, ttl: time.Second, tickets: map[string]fakeTicket{}, terminals: map[string]*fakeTerminal{}, epoch: strings.Repeat("e", 32), reattach: 4422, reattachReason: "session_unavailable", staleStatus: "rejected", desktopGeneration: 2}
	g.presented = func(int) (websocket.StatusCode, string) { return 4410, "ticket_expired" }
	g.srv = httptest.NewTLSServer(http.HandlerFunc(g.serve))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGateway) json(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (g *fakeGateway) serve(w http.ResponseWriter, r *http.Request) {
	c, e := r.Cookie("__Host-shapebox")
	if e != nil || c.Value != "private-cookie" || r.Header.Get("Origin") != g.srv.URL {
		g.mu.Lock()
		g.cookieRefusals++
		g.mu.Unlock()
		g.json(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	if r.Method != http.MethodGet && r.Header.Get("X-CSRF-Token") != "private-csrf" {
		g.json(w, 403, map[string]string{"error": "csrf"})
		return
	}
	base := "/v1/projects/" + strings.Repeat("a", 32) + "/machines/" + strings.Repeat("b", 32)
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/session":
		g.json(w, 200, map[string]any{"user": map[string]any{"id": fakeUser, "platform_admin": false}})
	case r.URL.Path == base+"/terminals" && r.Method == http.MethodPost:
		var in struct {
			Key string `json:"key"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		g.createdKeys = append(g.createdKeys, in.Key)
		id := randomHex()
		epoch, fresh := g.epoch, false
		if g.reuseEpoch && len(g.terminals) > 0 {
			// A broken agent that serves a new terminal under the old epoch.
			for _, old := range g.terminals {
				epoch, fresh = old.epoch, true
			}
		}
		g.terminals[id] = &fakeTerminal{id: id, epoch: epoch, fresh: fresh, sequence: 1}
		g.json(w, 202, map[string]any{"replayed": g.replay, "terminal": map[string]any{"id": id, "project_id": strings.Repeat("a", 32), "machine_id": strings.Repeat("b", 32), "machine_generation": 2}})
	case strings.HasPrefix(r.URL.Path, base+"/terminals/") && strings.HasSuffix(r.URL.Path, "/tickets"):
		g.issue(w, strings.Split(r.URL.Path, "/")[7])
	case strings.HasPrefix(r.URL.Path, base+"/terminals/") && strings.HasSuffix(r.URL.Path, "/attach"):
		g.mu.Unlock()
		g.attach(w, r, strings.Split(r.URL.Path, "/")[7], "shapebox-terminal-v1")
		g.mu.Lock()
	case r.URL.Path == base+"/desktops" && r.Method == http.MethodPost:
		g.createdKeys = append(g.createdKeys, "desktop")
		g.json(w, 202, map[string]any{"replayed": g.replay, "desktop": map[string]any{"id": strings.Repeat("d", 32), "discovery": map[string]any{"project_id": strings.Repeat("a", 32), "machine_id": strings.Repeat("b", 32), "machine_generation": g.desktopGeneration}}})
	case r.URL.Path == base+"/desktops/"+strings.Repeat("d", 32)+"/tickets":
		g.issue(w, "desktop")
	case r.URL.Path == base+"/desktops/"+strings.Repeat("d", 32)+"/attach":
		g.mu.Unlock()
		g.attach(w, r, "desktop", "shapebox-desktop-v1")
		g.mu.Lock()
	case r.URL.Path == base+"/desktops/"+strings.Repeat("d", 32) && r.Method == http.MethodDelete:
		g.desktopRevoked = true
		g.json(w, 200, map[string]any{"id": strings.Repeat("d", 32)})
	default:
		g.json(w, 404, map[string]string{"error": "not_found"})
	}
}

func (g *fakeGateway) issue(w http.ResponseWriter, target string) {
	tk := strings.Repeat("T", 32) + randomHex()[:11]
	g.tickets[tk] = fakeTicket{terminal: target, expires: time.Now().Add(g.ttl)}
	g.ticketsDuringRun++
	g.json(w, 201, map[string]any{"ticket": tk, "expires_at": time.Now().Add(g.ttl).UTC().Format(time.RFC3339Nano)})
}

func (g *fakeGateway) attach(w http.ResponseWriter, r *http.Request, target, protocol string) {
	if r.Header.Get("Sec-WebSocket-Protocol") != protocol {
		w.WriteHeader(400)
		return
	}
	c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol}})
	if e != nil {
		return
	}
	defer c.CloseNow()
	ctx := r.Context()
	_, b, e := c.Read(ctx)
	if e != nil {
		return
	}
	var hello struct {
		Ticket string `json:"ticket"`
	}
	json.Unmarshal(b, &hello)
	g.mu.Lock()
	tk, ok := g.tickets[hello.Ticket]
	switch {
	case !ok || tk.terminal != target:
		g.mu.Unlock()
		c.Close(4401, "unauthorized")
		return
	case tk.used:
		g.mu.Unlock()
		c.Close(4411, "ticket_used")
		return
	case time.Now().After(tk.expires):
		g.presentations++
		code, reason := g.presented(g.presentations)
		if code == 0 {
			tk.used = true
			g.tickets[hello.Ticket] = tk
			g.mu.Unlock()
			c.Write(ctx, websocket.MessageText, []byte(`{"version":1}`))
			c.Read(ctx)
			return
		}
		if code == 4411 {
			tk.used = true
			g.tickets[hello.Ticket] = tk
		}
		g.mu.Unlock()
		c.Close(code, reason)
		return
	}
	tk.used = true
	g.tickets[hello.Ticket] = tk
	term := g.terminals[target]
	if term != nil && g.stale && term.epoch != g.epoch && !term.fresh {
		code, reason := g.reattach, g.reattachReason
		g.mu.Unlock()
		c.Close(code, reason)
		return
	}
	g.mu.Unlock()
	if term == nil {
		c.Close(4003, "relay_ended")
		return
	}
	g.pty(ctx, c, term)
}

func (g *fakeGateway) result(term *fakeTerminal, extra map[string]any) []byte {
	v := map[string]any{"version": 1, "session_id": term.id, "agent_epoch": term.epoch, "request_sha256": strings.Repeat("f", 64), "status": "running", "next_sequence": term.sequence, "first_offset": 0, "next_offset": len(term.out)}
	for k, x := range extra {
		v[k] = x
	}
	b, _ := json.Marshal(v)
	return b
}

// pty answers terminal frames like the gateway after a successful open; once
// stale is set (the owning agent died), frames for an older epoch are
// rejected with stale_epoch.
func (g *fakeGateway) pty(ctx context.Context, c *websocket.Conn, term *fakeTerminal) {
	c.Write(ctx, websocket.MessageText, g.result(term, nil))
	for {
		_, b, e := c.Read(ctx)
		if e != nil {
			return
		}
		var f struct {
			Op       string `json:"op"`
			Sequence uint64 `json:"sequence"`
			Cursor   uint64 `json:"cursor"`
			Data     []byte `json:"data"`
		}
		json.Unmarshal(b, &f)
		g.mu.Lock()
		g.frames++
		stale := g.stale && term.epoch != g.epoch && !term.fresh
		status, epoch, code := g.staleStatus, g.rejectEpoch, g.rejectCode
		g.mu.Unlock()
		if stale {
			if status == "close" {
				c.Close(4003, "relay_ended")
				return
			}
			extra := map[string]any{"status": status, "error_code": "stale_epoch", "next_sequence": 0, "next_offset": 0}
			if epoch != "" {
				extra["agent_epoch"] = epoch
			}
			if code != "" {
				extra["error_code"] = code
			}
			c.Write(ctx, websocket.MessageText, g.result(term, extra))
			continue
		}
		switch f.Op {
		case "input":
			term.sequence = f.Sequence + 1
			s := string(f.Data)
			if strings.Contains(s, `\107\061\137\122\105\101\104\131\012`) {
				term.out = append(term.out, "G1_READY\r\n"...)
			}
			if strings.Contains(s, `\107\061\137\116\105\127\012`) {
				term.out = append(term.out, "G1_NEW\r\n"...)
			}
			c.Write(ctx, websocket.MessageText, g.result(term, nil))
		case "read":
			data := term.out[min(int(f.Cursor), len(term.out)):]
			c.Write(ctx, websocket.MessageText, g.result(term, map[string]any{"data": data, "next_offset": len(term.out)}))
		case "close":
			term.closed = true
			c.Write(ctx, websocket.MessageText, g.result(term, map[string]any{"status": "closed", "closed": true}))
			c.Close(4000, "session_ended")
			return
		}
	}
}

func (g *fakeGateway) client(t *testing.T, kase string) *client {
	cert := g.srv.Certificate()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	cfg := config{Case: kase, Run: "lw2-20261201-test", Origin: g.srv.URL, Project: strings.Repeat("a", 32), Machine: strings.Repeat("b", 32), Generation: 2}
	return newClient(cfg, session{UserID: fakeUser, Cookie: "private-cookie", CSRF: "private-csrf"}, roots)
}

func noSecrets(t *testing.T, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	for _, s := range []string{"private-cookie", "private-csrf", "TTTTTTTT"} {
		if bytes.Contains(b, []byte(s)) {
			t.Fatalf("output carries %s: %s", s, b)
		}
	}
}

func TestT1PassesOnlyOnTwoExpiredAnswers(t *testing.T) {
	holdMargin = 0
	defer func() { holdMargin = 5 * time.Second }()
	for _, kase := range []string{"T1-terminal", "T1-desktop"} {
		g := newFake(t)
		c := g.client(t, kase)
		if e := c.checkSession(context.Background()); e != nil {
			t.Fatal(e)
		}
		r, e := c.t1(context.Background(), time.Sleep)
		if e != nil || r["passed"] != true || r["ticket_not_consumed"] != true {
			t.Fatalf("%s: %v %v", kase, r, e)
		}
		noSecrets(t, r)
		if kase == "T1-terminal" {
			cl := r["cleanup"].(map[string]any)
			if cl["shell_closed"] != true || !expect(cl["close"].(closeObservation), "session_ended") {
				t.Fatal(cl)
			}
			if len(g.createdKeys) != 1 || g.createdKeys[0] != "lw2-20261201-test-t1-terminal" {
				t.Fatal(g.createdKeys)
			}
		} else if !g.desktopRevoked {
			t.Fatal("desktop not revoked")
		}
		if g.presentations != 2 || g.cookieRefusals != 0 {
			t.Fatal(g.presentations, g.cookieRefusals)
		}
	}
}

func TestT1FailsOnEveryOtherAnswer(t *testing.T) {
	holdMargin = 0
	defer func() { holdMargin = 5 * time.Second }()
	cases := map[string]func(n int) (websocket.StatusCode, string){
		"consumed":     func(n int) (websocket.StatusCode, string) { return 4410, "ticket_expired" },
		"unauthorized": func(int) (websocket.StatusCode, string) { return 4401, "unauthorized" },
		"wrong reason": func(int) (websocket.StatusCode, string) { return 4410, "ticket_used" },
		"accepted":     func(int) (websocket.StatusCode, string) { return 0, "" },
		"second used":  func(n int) (websocket.StatusCode, string) { return 4410 + websocket.StatusCode(n-1), "ticket_expired" },
		"first differs": func(n int) (websocket.StatusCode, string) {
			if n == 1 {
				return 4401, "unauthorized"
			}
			return 4410, "ticket_expired"
		},
	}
	for name, presented := range cases {
		for _, kase := range []string{"T1-terminal", "T1-desktop"} {
			g := newFake(t)
			g.presented = presented
			if name == "consumed" {
				g.presented = func(n int) (websocket.StatusCode, string) {
					if n == 1 {
						return 4410, "ticket_expired"
					}
					return 4411, "ticket_used"
				}
			}
			r, e := g.client(t, kase).t1(context.Background(), time.Sleep)
			if e == nil || r["passed"] != false {
				t.Fatalf("%s %s passed: %v", name, kase, r)
			}
			noSecrets(t, r)
			if name == "consumed" && r["ticket_not_consumed"] != false {
				t.Fatalf("%s: a 4411 second presentation recorded as not consumed", kase)
			}
			if kase == "T1-desktop" && !g.desktopRevoked {
				t.Fatalf("%s: desktop left unrevoked", name)
			}
		}
	}
	g := newFake(t)
	g.replay = true
	if _, e := g.client(t, "T1-terminal").t1(context.Background(), time.Sleep); e == nil || !strings.Contains(e.Error(), "replayed") {
		t.Fatal("replayed terminal adopted", e)
	}
	// A desktop created for another machine generation is revoked unused.
	g = newFake(t)
	g.desktopGeneration = 3
	if r, e := g.client(t, "T1-desktop").t1(context.Background(), time.Sleep); e == nil || !strings.Contains(e.Error(), "desktop_binding") || r["passed"] != false || !g.desktopRevoked || len(g.tickets) != 0 {
		t.Fatal("desktop of another generation used", r, e)
	}
}

// g1Harness plays m3_fm_g1_kill.py: it waits for armed, asks for quiet, kills
// the fake agent (a new epoch) and reports killed.
func g1Run(t *testing.T, g *fakeGateway, kill bool) (map[string]any, []map[string]any, error) {
	pollEvery, quietMax, readerWait = 50*time.Millisecond, 3*time.Second, 2*time.Second
	defer func() { pollEvery, quietMax, readerWait = 10*time.Second, 50*time.Second, 15*time.Second }()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := g.client(t, "G1")
	type res struct {
		r map[string]any
		e error
	}
	done := make(chan res, 1)
	go func() {
		r, e := c.g1(context.Background(), readLines(inR), outW)
		outW.Close()
		done <- res{r, e}
	}()
	var lines []map[string]any
	dec := json.NewDecoder(outR)
	next := func() map[string]any {
		var v map[string]any
		if dec.Decode(&v) != nil {
			return nil
		}
		lines = append(lines, v)
		return v
	}
	if v := next(); v == nil || v["stage"] != "armed" || !regexp.MustCompile(`^/data/guest-crash-[0-9a-f]{32}\.pid$`).MatchString(v["probe_path"].(string)) {
		t.Fatalf("armed: %v", v)
	}
	time.Sleep(200 * time.Millisecond) // keepalive reads run
	io.WriteString(inW, "quiet\n")
	if v := next(); v == nil || v["stage"] != "quiet" {
		t.Fatalf("quiet: %v", v)
	}
	g.mu.Lock()
	quietFrames := g.frames
	g.mu.Unlock()
	time.Sleep(300 * time.Millisecond) // six poll periods
	g.mu.Lock()
	if g.frames != quietFrames {
		t.Errorf("%d frames sent inside the quiet window", g.frames-quietFrames)
	}
	g.mu.Unlock()
	if kill {
		g.mu.Lock()
		g.stale, g.epoch = true, strings.Repeat("9", 32)
		g.mu.Unlock()
		io.WriteString(inW, "killed\n")
	}
	go io.Copy(io.Discard, outR)
	r := <-done
	return r.r, lines, r.e
}

func TestG1ReadsStaleEpochThenSessionUnavailable(t *testing.T) {
	g := newFake(t)
	r, _, e := g1Run(t, g, true)
	if e != nil || r["passed"] != true {
		t.Fatalf("%v %v", r, e)
	}
	stale := r["still_attached"].([]map[string]any)
	if len(stale) != 3 || stale[0]["op"] != "input" || stale[1]["op"] != "read" || stale[2]["op"] != "resize" {
		t.Fatal(stale)
	}
	for _, s := range stale {
		if s["stale_epoch"] != true || s["error_code"] != "stale_epoch" || s["status"] != "rejected" {
			t.Fatal(s)
		}
	}
	if !expect(r["reattach_close"].(closeObservation), "session_unavailable") {
		t.Fatal(r["reattach_close"])
	}
	nw := r["new"].(map[string]any)
	if nw["new_epoch"] != true || nw["shell_works"] != true || nw["shell_closed"] != true {
		t.Fatal(nw)
	}
	if strings.Join(g.createdKeys, ",") != "lw2-20261201-test-g1-old,lw2-20261201-test-g1-new" {
		t.Fatal(g.createdKeys)
	}
	noSecrets(t, r)
}

func TestG1FailsWhenTheOldSessionIsNotStaleOrTheCloseDiffers(t *testing.T) {
	for name, set := range map[string]func(*fakeGateway){
		"adopted":          func(g *fakeGateway) { g.staleStatus = "running" },
		"unknown":          func(g *fakeGateway) { g.staleStatus = "unknown" },
		"closed instead":   func(g *fakeGateway) { g.staleStatus = "close" },
		"reattach 4003":    func(g *fakeGateway) { g.reattach, g.reattachReason = 4003, "relay_ended" },
		"reattach 4412":    func(g *fakeGateway) { g.reattach, g.reattachReason = 4412, "generation_mismatch" },
		"reattach untyped": func(g *fakeGateway) { g.reattach, g.reattachReason = 4422, "" },
		"other epoch":      func(g *fakeGateway) { g.rejectEpoch = strings.Repeat("7", 32) },
		"other error":      func(g *fakeGateway) { g.rejectCode = "not_found" },
		"epoch reused":     func(g *fakeGateway) { g.reuseEpoch = true },
	} {
		g := newFake(t)
		set(g)
		r, _, e := g1Run(t, g, true)
		if e == nil || r["passed"] != false {
			t.Fatalf("%s passed: %v", name, r)
		}
	}
}

func TestG1RefusesToWaitPastTheQuietWindow(t *testing.T) {
	g := newFake(t)
	start := time.Now()
	r, _, e := g1Run(t, g, false)
	if e == nil || !strings.Contains(e.Error(), "quiet_window_exceeded") || r["passed"] != false {
		t.Fatal(r, e)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("quiet window unbounded")
	}
}

// The quiet window starts from a fresh read, so the gateway's 60 s frame idle
// bound cannot fire inside it even when the last poll was pollEvery ago.
func TestG1ReadsOnceBeforeAcknowledgingQuiet(t *testing.T) {
	g := newFake(t)
	pollEvery = time.Hour
	defer func() { pollEvery = 10 * time.Second }()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, e := g.client(t, "G1").g1(context.Background(), readLines(inR), outW)
		outW.Close()
		done <- e
	}()
	dec := json.NewDecoder(outR)
	var v map[string]any
	if dec.Decode(&v) != nil || v["stage"] != "armed" {
		t.Fatal(v)
	}
	g.mu.Lock()
	before := g.frames
	g.mu.Unlock()
	io.WriteString(inW, "quiet\n")
	if dec.Decode(&v) != nil || v["stage"] != "quiet" {
		t.Fatal(v)
	}
	g.mu.Lock()
	after := g.frames
	g.mu.Unlock()
	if after != before+1 {
		t.Fatalf("%d frames between quiet and its acknowledgement, want 1", after-before)
	}
	go io.Copy(io.Discard, outR)
	inW.Close()
	if e := <-done; e == nil {
		t.Fatal("closed control channel passed")
	}
}

func TestG1RefusesAnUnexpectedControlLine(t *testing.T) {
	g := newFake(t)
	pollEvery = 50 * time.Millisecond
	defer func() { pollEvery = 10 * time.Second }()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, e := g.client(t, "G1").g1(context.Background(), readLines(inR), outW)
		outW.Close()
		done <- e
	}()
	json.NewDecoder(outR).Decode(new(any))
	go io.Copy(io.Discard, outR)
	io.WriteString(inW, "killed\n") // killed before quiet
	if e := <-done; e == nil || !strings.Contains(e.Error(), "unexpected_control") {
		t.Fatal(e)
	}
}

// run() refuses before any request: a malformed environment, a public CA or
// session file, or an existing receipt.
func TestRunRefusesBeforeAnyRequest(t *testing.T) {
	var out bytes.Buffer
	m := goodEnv()
	m["RUN"] = "bad"
	if code := run(func(k string) string { return m[k] }, strings.NewReader(""), &out); code != 2 || !strings.HasPrefix(out.String(), "refused: RUN must be") {
		t.Fatal(code, out.String())
	}
	base, e := os.MkdirTemp(os.Getenv("HOME"), ".stream-close-test-")
	if e != nil {
		t.Skip("no private HOME directory")
	}
	defer os.RemoveAll(base)
	os.Chmod(base, 0700)
	ca := filepath.Join(base, "ca.pem")
	os.WriteFile(ca, []byte("not a certificate"), 0600)
	if _, e := protected(ca, 1024); e != nil {
		t.Skip("HOME has a group- or world-writable ancestor")
	}
	state := filepath.Join(base, "state")
	os.Mkdir(state, 0700)
	receipts := filepath.Join(base, "receipts")
	os.Mkdir(receipts, 0700)
	m = goodEnv()
	m["CA_FILE"], m["STATE_DIR"], m["RECEIPT_DIR"] = ca, state, receipts
	env := func(k string) string { return m[k] }
	out.Reset()
	if code := run(env, strings.NewReader(""), &out); code != 2 || !strings.Contains(out.String(), "CA_FILE") {
		t.Fatal(code, out.String())
	}
	g := newFake(t)
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: g.srv.Certificate().Raw}), 0600)
	m["ORIGIN"] = g.srv.URL
	out.Reset()
	if code := run(env, strings.NewReader(""), &out); code != 2 || !strings.Contains(out.String(), "STATE_DIR") {
		t.Fatal(code, out.String())
	}
	s := session{Version: 1, Origin: g.srv.URL, UserID: fakeUser, Cookie: "private-cookie", CSRF: "private-csrf", ExpiresAt: time.Now().Add(time.Hour)}
	b, _ := json.Marshal(s)
	sessionPath := filepath.Join(state, "session.json")
	if err := os.WriteFile(sessionPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	// Explicitly expose the fake session even when the process umask is 077.
	if err := os.Chmod(sessionPath, 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run(env, strings.NewReader(""), &out); code != 2 || !strings.Contains(out.String(), "STATE_DIR") {
		t.Fatal("public session accepted", code, out.String())
	}
	if err := os.Chmod(sessionPath, 0600); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(receipts, receiptName(config{Case: m["CASE"], Run: m["RUN"]})), []byte("{}"), 0600)
	out.Reset()
	if code := run(env, strings.NewReader(""), &out); code != 2 || !strings.Contains(out.String(), "receipt") {
		t.Fatal("existing receipt overwritten", code, out.String())
	}
	if g.cookieRefusals != 0 || len(g.createdKeys) != 0 || g.ticketsDuringRun != 0 {
		t.Fatal("a refused run sent a request")
	}
	// A full run writes exactly one private receipt with no secret in it.
	os.Remove(filepath.Join(receipts, receiptName(config{Case: m["CASE"], Run: m["RUN"]})))
	holdMargin = 0
	defer func() { holdMargin = 5 * time.Second }()
	out.Reset()
	if code := run(env, strings.NewReader(""), &out); code != 0 {
		t.Fatal(code, out.String())
	}
	path := filepath.Join(receipts, receiptName(config{Case: m["CASE"], Run: m["RUN"]}))
	st, e := os.Stat(path)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(path)
	noSecrets(t, string(raw))
	noSecrets(t, out.String())
	var rec map[string]any
	if json.Unmarshal(raw, &rec) != nil || rec["passed"] != true || rec["case"] != "T1-terminal" {
		t.Fatal(string(raw))
	}
	if code := run(env, strings.NewReader(""), &out); code != 2 {
		t.Fatal("second run with the same RUN accepted")
	}
}

func TestReceiptDirectoryMustBePrivate(t *testing.T) {
	base, e := os.MkdirTemp(os.Getenv("HOME"), ".stream-close-receipt-")
	if e != nil {
		t.Skip("no HOME")
	}
	defer os.RemoveAll(base)
	os.Chmod(base, 0755)
	if writeReceipt(base, "x.json", map[string]any{}) == nil {
		t.Fatal("public receipt directory accepted")
	}
	os.Chmod(base, 0700)
	if e = writeReceipt(base, "x.json", map[string]any{}); e != nil {
		t.Fatal(e)
	}
	if writeReceipt(base, "x.json", map[string]any{}) == nil {
		t.Fatal("receipt overwritten")
	}
}

func TestSessionMustBeCurrentPrivateAndForTheOrigin(t *testing.T) {
	base, e := os.MkdirTemp(os.Getenv("HOME"), ".stream-close-session-")
	if e != nil {
		t.Skip("no HOME")
	}
	defer os.RemoveAll(base)
	os.Chmod(base, 0700)
	path := filepath.Join(base, "session.json")
	now := time.Now()
	write := func(s session) {
		b, _ := json.Marshal(s)
		os.WriteFile(path, b, 0600)
		os.Chmod(path, 0600)
	}
	good := session{Version: 1, Origin: "https://127.0.0.1:1", UserID: fakeUser, Cookie: "c", CSRF: "x", ExpiresAt: now.Add(time.Hour)}
	write(good)
	if _, e := protected(path, 16384); e != nil {
		t.Skip("HOME has a group- or world-writable ancestor")
	}
	if _, e := loadSession(path, good.Origin, now); e != nil {
		t.Fatal(e)
	}
	for name, s := range map[string]session{
		"expiring": func() session { s := good; s.ExpiresAt = now.Add(5 * time.Minute); return s }(),
		"origin":   func() session { s := good; s.Origin = "https://127.0.0.1:2"; return s }(),
		"version":  func() session { s := good; s.Version = 2; return s }(),
		"user":     func() session { s := good; s.UserID = "x"; return s }(),
		"cookie":   func() session { s := good; s.Cookie = ""; return s }(),
	} {
		write(s)
		if _, e := loadSession(path, good.Origin, now); e == nil {
			t.Fatal(name, "accepted")
		}
	}
	os.WriteFile(path, []byte(`{"version":1,"extra":true}`), 0600)
	if _, e := loadSession(path, good.Origin, now); e == nil {
		t.Fatal("unknown field accepted")
	}
}
