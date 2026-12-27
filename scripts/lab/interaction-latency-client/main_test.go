package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func cfgLine(over map[string]any) []byte {
	m := map[string]any{"origin": "https://cp.lab.test:8443", "ca": "/ca.pem", "email": "e@x.test", "password": "pw",
		"project": "p1", "machine": "m1", "mode": "terminal", "samples": 10}
	for k, v := range over {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	b, _ := json.Marshal(m)
	return b
}

func TestConfigDefaultsAndBounds(t *testing.T) {
	c, e := parseConfig(cfgLine(nil))
	if e != nil || *c.Warmup != 3 || c.IntervalMS != 200 || c.Samples != 10 {
		t.Fatal(c, e)
	}
	c, e = parseConfig(cfgLine(map[string]any{"warmup": 0, "mode": "desktop", "samples": maxSamples, "interval_ms": 20}))
	if e != nil || *c.Warmup != 0 || c.Mode != "desktop" {
		t.Fatal(e)
	}
	for name, over := range map[string]map[string]any{
		"http origin":     {"origin": "http://cp:80"},
		"origin path":     {"origin": "https://cp/x"},
		"origin userinfo": {"origin": "https://a@cp"},
		"bare scheme":     {"origin": "https://"},
		"no ca":           {"ca": ""},
		"no password":     {"password": nil},
		"no email":        {"email": ""},
		"bad project":     {"project": "../p"},
		"bad machine":     {"machine": ""},
		"bad mode":        {"mode": "android"},
		"zero samples":    {"samples": 0},
		"many samples":    {"samples": maxSamples + 1},
		"neg warmup":      {"warmup": -1},
		"big warmup":      {"warmup": maxWarmup + 1},
		"fast interval":   {"interval_ms": 19},
		"slow interval":   {"interval_ms": 10001},
		"unknown field":   {"extra": 1},
	} {
		if _, e := parseConfig(cfgLine(over)); e == nil {
			t.Error(name, "accepted")
		}
	}
	if _, e := parseConfig([]byte(`{"mode":"terminal"} {}`)); e == nil {
		t.Fatal("trailing object accepted")
	}
}

func TestSummaryNearestRankExcludesWarmup(t *testing.T) {
	var s []Sample
	s = append(s, Sample{Warmup: true, LatencyNS: 1_000_000})
	for i := 100; i >= 1; i-- {
		s = append(s, Sample{LatencyNS: int64(i)})
	}
	got := summarize(s)
	want := Summary{Count: 100, MinNS: 1, P50NS: 50, P90NS: 90, P99NS: 99, MaxNS: 100}
	if got != want {
		t.Fatal(got)
	}
	if got := summarize([]Sample{{LatencyNS: 7}, {LatencyNS: 3}, {LatencyNS: 5}}); got != (Summary{3, 3, 5, 7, 7, 7}) {
		t.Fatal(got)
	}
	if summarize([]Sample{{Warmup: true, LatencyNS: 5}}) != (Summary{}) {
		t.Fatal("warmup-only summary not empty")
	}
	if percentile(nil, 50) != 0 || percentile([]int64{4}, 0) != 4 {
		t.Fatal("percentile edge")
	}
}

func TestCompleteSummaryExcludesWarmupAndRanksIndependently(t *testing.T) {
	samples := []Sample{{Warmup: true, CompleteNS: 999}, {LatencyNS: 1, CompleteNS: 90}, {LatencyNS: 3, CompleteNS: 40}, {LatencyNS: 2, CompleteNS: 80}}
	complete := summarizeBy(samples, func(s Sample) int64 { return s.CompleteNS })
	if complete != (Summary{3, 40, 80, 90, 90, 90}) || summarize(samples).P50NS != 2 {
		t.Fatal(complete)
	}
}

// fakeShell is an echoing PTY behind the terminal frame protocol. Echoed bytes
// become readable only after `delay` read polls.
type fakeShell struct {
	seq      uint64
	out      []byte
	delay    int
	pending  int
	noEcho   bool
	badClose bool
	badAck   bool
	stopAt   int
	reads    int
	inputs   [][]byte
	extra    []byte // delivered by the first read after the next sample byte, before its echo
	held     []byte
	closed   bool
	clockAdv func()
}

func (f *fakeShell) exchange(_ context.Context, fr map[string]any) (*terminalReply, error) {
	if f.clockAdv != nil {
		f.clockAdv()
	}
	switch fr["op"] {
	case "input":
		if fr["sequence"].(uint64) != f.seq {
			return nil, errors.New("sequence gap")
		}
		d := fr["data"].([]byte)
		f.inputs = append(f.inputs, append([]byte(nil), d...))
		if !f.noEcho && d[0] != 0x15 {
			if f.extra != nil {
				f.out, f.held, f.extra = append(f.out, f.extra...), d, nil
			} else {
				f.out = append(f.out, d...)
			}
		}
		if d[0] == 0x15 {
			f.out = append(f.out, '\r')
		}
		f.pending = f.delay
		f.seq++
		next := f.seq
		if f.badAck {
			next++
		}
		return &terminalReply{Status: "running", NextSequence: next}, nil
	case "read":
		f.reads++
		if f.stopAt > 0 && f.reads >= f.stopAt {
			return &terminalReply{Status: "exited"}, nil
		}
		cur := fr["cursor"].(uint64)
		if f.pending > 0 {
			f.pending--
			return &terminalReply{Status: "running", FirstOffset: new(uint64), NextOffset: &cur}, nil
		}
		if cur > uint64(len(f.out)) {
			return nil, errors.New("cursor beyond output")
		}
		data := f.out[cur:]
		next := uint64(len(f.out))
		if f.held != nil {
			f.out, f.held = append(f.out, f.held...), nil
		}
		return &terminalReply{Status: "running", FirstOffset: new(uint64), NextOffset: &next, Data: data}, nil
	case "close":
		f.closed = true
		if f.badClose {
			return &terminalReply{Status: "running"}, nil
		}
		return &terminalReply{Status: "closed"}, nil
	}
	return nil, errors.New("unknown op")
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { c.t = c.t.Add(time.Millisecond); return c.t }

func TestTerminalMeasureCountsPollsAndClearsLine(t *testing.T) {
	sh := &fakeShell{seq: 7, delay: 3}
	clk := &fakeClock{t: time.Unix(0, 0)}
	var slept []time.Duration
	ts := &termSession{x: sh, seq: 7, now: clk.now, sleep: func(d time.Duration) { slept = append(slept, d) }}
	out, e := ts.measure(context.Background(), 2, 45, 30*time.Millisecond)
	if e != nil {
		t.Fatal(e)
	}
	if len(out) != 47 || !out[0].Warmup || !out[1].Warmup || out[2].Warmup {
		t.Fatal("warmup marking", len(out))
	}
	for i, s := range out {
		// four reads per sample: three empty polls, then the echo
		if s.Polls != 4 || s.Index != i || s.LatencyNS <= s.AckNS || s.LastPollNS != int64(time.Millisecond) {
			t.Fatal(i, s)
		}
		// ack: t0, exchange, now -> 1 ms; each poll costs now,exchange-less,now = 2 ms
		if s.AckNS != int64(time.Millisecond) || s.LatencyNS != int64(9*time.Millisecond) {
			t.Fatal("timing", i, s)
		}
	}
	clears := 0
	for _, in := range sh.inputs {
		if in[0] == 0x15 {
			clears++
		}
	}
	// start, at sample 40, end
	if clears != 3 || sh.inputs[0][0] != 0x15 || sh.inputs[len(sh.inputs)-1][0] != 0x15 || sh.inputs[41][0] != 0x15 {
		t.Fatal("line clears", clears)
	}
	if sh.inputs[1][0] != 'a' || sh.inputs[2][0] != 'b' || sh.inputs[27][0] != 'a' {
		t.Fatal("sample bytes")
	}
	if ts.seq != 7+uint64(len(sh.inputs)) || len(slept) != 47 || slept[0] != 30*time.Millisecond {
		t.Fatal("sequence or pacing", ts.seq, len(slept))
	}
}

func TestTerminalMeasureFailures(t *testing.T) {
	old := sampleDeadline
	sampleDeadline = 50 * time.Millisecond
	defer func() { sampleDeadline = old }()
	clk := func() func() time.Time { c := &fakeClock{t: time.Unix(0, 0)}; return c.now }
	nosleep := func(time.Duration) {}
	cases := map[string]*fakeShell{
		"no echo":    {seq: 1, noEcho: true},
		"bad ack":    {seq: 1, badAck: true},
		"exited":     {seq: 1, stopAt: 3},
		"never idle": {seq: 1},
	}
	want := map[string]string{
		"no echo":    "echo absent",
		"bad ack":    "input not acknowledged",
		"exited":     "terminal stopped during measurement",
		"never idle": "never went quiet",
	}
	for name, sh := range cases {
		ts := &termSession{x: sh, seq: 1, now: clk(), sleep: nosleep}
		if name == "never idle" {
			ts.x = &noisy{sh}
		}
		if _, e := ts.measure(context.Background(), 0, 3, 0); e == nil || !strings.Contains(e.Error(), want[name]) {
			t.Error(name, e)
		}
	}
	// Unrelated output does not end a sample; only the sent byte does.
	sh := &fakeShell{seq: 1, extra: []byte("zzz")}
	ts := &termSession{x: sh, seq: 1, now: clk(), sleep: nosleep}
	out, e := ts.measure(context.Background(), 0, 2, 0)
	if e != nil || out[0].Polls != 2 || out[1].Polls != 1 {
		t.Fatal(out, e)
	}
}

// noisy always has fresh output, so drain never sees a quiet read.
type noisy struct{ *fakeShell }

func (n *noisy) exchange(ctx context.Context, fr map[string]any) (*terminalReply, error) {
	if fr["op"] == "read" {
		n.out = append(n.out, '.')
	}
	return n.fakeShell.exchange(ctx, fr)
}

// ---- RFB fakes ----

type rfbServer struct {
	writeUpdate func(net.Conn, []byte) // optional fragmentation or stream interruption
	trailing    bool                   // a far update follows each pointer hit
	w, h        int
	bpp         byte
	version     string
	noNone      bool
	secFail     bool
	nameLen     uint32
	noise       bool // a far update precedes every near one
	never       bool // only far updates
	omitInitial bool // no pixels arrive until the first measured input
	badEncoding bool
	mu          sync.Mutex
	pointers    [][2]int
	encodings   []int32
	requests    int
}

func (s *rfbServer) serve(c net.Conn) {
	defer c.Close()
	ver := s.version
	if ver == "" {
		ver = "RFB 003.008\n"
	}
	c.Write([]byte(ver))
	if _, e := readFull(c, 12); e != nil {
		return
	}
	if s.noNone {
		c.Write([]byte{1, 2})
	} else {
		c.Write([]byte{2, 2, 1})
	}
	if _, e := readFull(c, 1); e != nil {
		return
	}
	if s.secFail {
		c.Write([]byte{0, 0, 0, 1})
	} else {
		c.Write([]byte{0, 0, 0, 0})
	}
	if _, e := readFull(c, 1); e != nil {
		return
	}
	si := make([]byte, 24)
	binary.BigEndian.PutUint16(si[0:], uint16(s.w))
	binary.BigEndian.PutUint16(si[2:], uint16(s.h))
	si[4] = s.bpp
	name := s.nameLen
	if name == 0 {
		name = 4
	}
	binary.BigEndian.PutUint32(si[20:], name)
	c.Write(si)
	if name <= 4096 {
		c.Write(bytes.Repeat([]byte{'n'}, int(name)))
	}
	outstanding := 0
	var queue []rect
	send := func() {
		for outstanding > 0 && len(queue) > 0 {
			r := queue[0]
			queue = queue[1:]
			outstanding--
			m := []byte{0, 0, 0, 1}
			rh := make([]byte, 12)
			binary.BigEndian.PutUint16(rh[0:], uint16(r.x))
			binary.BigEndian.PutUint16(rh[2:], uint16(r.y))
			binary.BigEndian.PutUint16(rh[4:], uint16(r.w))
			binary.BigEndian.PutUint16(rh[6:], uint16(r.h))
			if s.badEncoding {
				binary.BigEndian.PutUint32(rh[8:], 7)
			}
			msg := append(append(m, rh...), make([]byte, r.w*r.h*int(s.bpp/8))...)
			if s.writeUpdate != nil {
				s.writeUpdate(c, msg)
			} else {
				c.Write(msg)
			}
		}
	}
	for {
		t, e := readFull(c, 1)
		if e != nil {
			return
		}
		switch t[0] {
		case 2:
			h, _ := readFull(c, 3)
			n := int(binary.BigEndian.Uint16(h[1:]))
			b, _ := readFull(c, 4*n)
			s.mu.Lock()
			for i := 0; i < n; i++ {
				s.encodings = append(s.encodings, int32(binary.BigEndian.Uint32(b[4*i:])))
			}
			s.mu.Unlock()
		case 3:
			b, e := readFull(c, 9)
			if e != nil {
				return
			}
			s.mu.Lock()
			s.requests++
			s.mu.Unlock()
			outstanding++
			if b[0] == 0 && !s.omitInitial {
				queue = append(queue, rect{0, 0, s.w, s.h})
			}
			send()
		case 5:
			b, e := readFull(c, 5)
			if e != nil {
				return
			}
			x, y := int(binary.BigEndian.Uint16(b[1:])), int(binary.BigEndian.Uint16(b[3:]))
			s.mu.Lock()
			s.pointers = append(s.pointers, [2]int{x, y})
			omit := s.omitInitial && len(s.pointers) == 1
			s.mu.Unlock()
			if omit {
				continue
			}
			if s.noise || s.never {
				queue = append(queue, rect{0, 0, 2, 2})
			}
			if !s.never {
				queue = append(queue, rect{max(x-8, 0), max(y-8, 0), 16, 16})
				if s.trailing {
					queue = append(queue, rect{0, 0, 3, 3})
				}
			}
			send()
		default:
			return
		}
	}
}

func pipeDisplay(t *testing.T, s *rfbServer) (*display, error) {
	a, b := net.Pipe()
	go s.serve(b)
	t.Cleanup(func() { a.Close() })
	return handshake(a)
}

func TestRFBHandshakeRefusals(t *testing.T) {
	for name, s := range map[string]*rfbServer{
		"version":    {w: 320, h: 64, bpp: 32, version: "RFB 003.003\n"},
		"no none":    {w: 320, h: 64, bpp: 32, noNone: true},
		"sec fail":   {w: 320, h: 64, bpp: 32, secFail: true},
		"too wide":   {w: maxDesktopWidth + 1, h: 64, bpp: 32},
		"too tall":   {w: 320, h: maxDesktopHeight + 1, bpp: 32},
		"too narrow": {w: minDesktopWidth - 1, h: 64, bpp: 32},
		"zero":       {w: 0, h: 64, bpp: 32},
		"bpp 24":     {w: 320, h: 64, bpp: 24},
		"long name":  {w: 320, h: 64, bpp: 32, nameLen: 257},
	} {
		if _, e := pipeDisplay(t, s); e == nil {
			t.Error(name, "accepted")
		}
	}
	s := &rfbServer{w: maxDesktopWidth, h: maxDesktopHeight, bpp: 16}
	d, e := pipeDisplay(t, s)
	if e != nil || d.width != maxDesktopWidth || d.height != maxDesktopHeight || d.bpp != 16 {
		t.Fatal(d, e)
	}
}

func TestHitsIgnoresUpdatesStartedBeforeTheEvent(t *testing.T) {
	t0 := time.Unix(100, 0)
	at := update{started: t0, header: t0, rects: []rect{{0, 0, 2, 2}, {90, 90, 4, 4}}}
	if !hits(at, t0, 100, 100) {
		t.Fatal("update at t0 with a near rectangle missed")
	}
	early := at
	early.started = t0.Add(-time.Nanosecond)
	early.header = early.started
	if hits(early, t0, 100, 100) {
		t.Fatal("update that began before the event counted")
	}
	far := update{started: t0, header: t0.Add(time.Millisecond), rects: []rect{{0, 0, 2, 2}}}
	if hits(far, t0, 100, 100) || hits(update{started: t0, header: t0}, t0, 100, 100) {
		t.Fatal("far or empty update counted")
	}
}

// A type byte and the other three header bytes are separate reads. Map
// the byte position to a clock so a pointer can fall between those reads.
type timedRFBInput struct {
	net.Conn
	input *bytes.Reader
}

func (c timedRFBInput) Read(p []byte) (int, error) { return c.input.Read(p) }

func TestDesktopSplitHeaderExcludesPrePointerUpdate(t *testing.T) {
	// Two identical one-pixel updates at the pointer position.
	frame := []byte{0, 0, 0, 1, 0, 100, 0, 100, 0, 1, 0, 1, 0, 0, 0, 0, 42}
	wire := bytes.Repeat(frame, 2)
	input := bytes.NewReader(wire)
	base := time.Unix(100, 0)
	d := display{
		conn: timedRFBInput{input: input}, width: 320, height: 200, bpp: 8,
		events: make(chan update, 3), // Two updates followed by EOF.
		now: func() time.Time {
			return base.Add(time.Duration(len(wire)-input.Len()) * time.Millisecond)
		},
	}
	d.reader()
	t0 := base.Add(2 * time.Millisecond)
	old, fresh := <-d.events, <-d.events
	if old.err != nil || old.header.Sub(t0) != 2*time.Millisecond || hits(old, t0, 100, 100) {
		t.Fatal("counted an update whose type byte preceded the pointer", old)
	}
	if fresh.err != nil || !hits(fresh, t0, 100, 100) || fresh.header.Sub(t0) != 19*time.Millisecond || fresh.done.Sub(t0) != 32*time.Millisecond {
		t.Fatal("lost the fresh update or changed its header and completion timing", fresh)
	}
	if got := d.bytes.Load(); got != int64(len(wire)) {
		t.Fatal("expected both updates in traffic totals", got)
	}
}

func TestNearBox(t *testing.T) {
	for _, c := range []struct {
		r    rect
		x, y int
		want bool
	}{
		{rect{100, 100, 0, 1}, 100, 100, false},
		{rect{100, 100, 1, 0}, 100, 100, false},
		{rect{100, 100, 1, 1}, 100, 100, true},
		{rect{132, 100, 1, 1}, 100, 100, true},
		{rect{133, 100, 1, 1}, 100, 100, false},
		{rect{61, 100, 8, 1}, 100, 100, true}, // covers 61..68; the box starts at 68
		{rect{60, 100, 8, 1}, 100, 100, false},
		{rect{100, 133, 1, 1}, 100, 100, false},
		{rect{100, 60, 1, 9}, 100, 100, true},
		{rect{100, 59, 1, 9}, 100, 100, false},
		{rect{0, 0, 320, 200}, 100, 100, true},
	} {
		if near(c.r, c.x, c.y) != c.want {
			t.Error(c)
		}
	}
}

func TestDesktopMeasureSkipsFarUpdates(t *testing.T) {
	for _, noise := range []bool{false, true} {
		s := &rfbServer{w: 320, h: 200, bpp: 32, noise: noise}
		d, e := pipeDisplay(t, s)
		if e != nil {
			t.Fatal(e)
		}
		d.quiet = 20 * time.Millisecond
		var slept int
		d.sleep = func(time.Duration) { slept++ }
		out, e := d.measure(context.Background(), 1, 6, time.Millisecond)
		if e != nil {
			t.Fatal(e)
		}
		if len(out) != 7 || !out[0].Warmup || out[1].Warmup || slept != 7 {
			t.Fatal(len(out), slept)
		}
		wantUpdates := 1
		if noise {
			wantUpdates = 2
		}
		for _, x := range out {
			if x.Updates != wantUpdates || x.LatencyNS <= 0 || x.CompleteNS < x.LatencyNS {
				t.Fatal(noise, x)
			}
		}
		s.mu.Lock()
		// the initial pointer, then one move per sample alternating 40 and 280
		if len(s.pointers) != 8 || s.pointers[1] != [2]int{40, 100} || s.pointers[2] != [2]int{280, 100} || s.pointers[0] != [2]int{280, 100} {
			t.Fatal(s.pointers)
		}
		if len(s.encodings) != 1 || s.encodings[0] != 0 {
			t.Fatal("encodings", s.encodings)
		}
		// one non-incremental plus one incremental per consumed update
		if s.requests != 1+d.updates {
			t.Fatal("outstanding request discipline", s.requests, d.updates)
		}
		s.mu.Unlock()
		if d.bytes.Load() < int64(320*200*4) {
			t.Fatal("initial full frame not counted", d.bytes.Load())
		}
	}
}

func TestDesktopMeasureFailures(t *testing.T) {
	old := sampleDeadline
	sampleDeadline = 100 * time.Millisecond
	defer func() { sampleDeadline = old }()
	for name, s := range map[string]*rfbServer{
		"never near":   {w: 320, h: 200, bpp: 32, never: true},
		"bad encoding": {w: 320, h: 200, bpp: 32, badEncoding: true},
	} {
		d, e := pipeDisplay(t, s)
		if e != nil {
			t.Fatal(e)
		}
		d.quiet = 10 * time.Millisecond
		d.sleep = func(time.Duration) {}
		if _, e := d.measure(context.Background(), 0, 2, 0); e == nil {
			t.Error(name, "measured")
		}
	}
	// A rectangle outside the framebuffer ends the stream.
	a, b := net.Pipe()
	defer a.Close()
	d := &display{conn: a, width: 10, height: 10, bpp: 32, events: make(chan update, 4), now: time.Now}
	go d.reader()
	go func() {
		rh := []byte{0, 0, 0, 1, 0, 5, 0, 5, 0, 6, 0, 1, 0, 0, 0, 0}
		b.Write(rh)
	}()
	if u := <-d.events; u.err == nil {
		t.Fatal("rectangle outside framebuffer accepted")
	}
	b.Close()
}

// ---- end to end through a fake gateway ----

type gateway struct {
	firstEcho   string // replace the first measured read reply
	badIdentity string
	t           *testing.T
	srv         *httptest.Server
	rfb         *rfbServer
	creates     []map[string]any
	tickets     []map[string]any
	mu          sync.Mutex
	loginErr    bool
	noProto     bool // attach negotiates no subprotocol
	revoked     []string
	noRevoke    bool // DELETE of a desktop fails
	badClose    bool // the terminal does not confirm close
}

func (g *gateway) handler(w http.ResponseWriter, r *http.Request) {
	auth := func() bool {
		ck, e := r.Cookie("lab")
		return e == nil && ck.Value == "session" && r.Header.Get("X-CSRF-Token") == "csrf-1" && r.Header.Get("Origin") == g.srv.URL
	}
	body := map[string]any{}
	if r.Method == http.MethodPost {
		json.NewDecoder(r.Body).Decode(&body)
	}
	reply := func(code int, v any) { w.WriteHeader(code); json.NewEncoder(w).Encode(v) }
	base := "/v1/projects/p1/machines/m1/"
	switch {
	case r.URL.Path == "/v1/login":
		if g.loginErr || body["password"] != "pw-secret" {
			reply(401, map[string]any{"error": "denied"})
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "lab", Value: "session", Path: "/", Secure: true})
		reply(200, map[string]any{"csrf": "csrf-1"})
	case r.URL.Path == base+"terminals" && auth():
		g.mu.Lock()
		g.creates = append(g.creates, body)
		g.mu.Unlock()
		reply(202, map[string]any{"terminal": map[string]any{"id": "t1"}})
	case r.URL.Path == base+"desktops" && auth():
		g.mu.Lock()
		g.creates = append(g.creates, body)
		g.mu.Unlock()
		reply(202, map[string]any{"desktop": map[string]any{"id": "d1"}})
	case r.Method == http.MethodDelete && r.URL.Path == base+"desktops/d1" && auth():
		g.mu.Lock()
		g.revoked = append(g.revoked, r.URL.Path)
		g.mu.Unlock()
		if g.noRevoke {
			reply(409, map[string]any{"error": "conflict"})
			return
		}
		reply(200, map[string]any{"id": "d1", "revoked": true})
	case strings.HasSuffix(r.URL.Path, "/tickets") && auth():
		g.mu.Lock()
		g.tickets = append(g.tickets, body)
		g.mu.Unlock()
		reply(201, map[string]any{"ticket": "tk-" + r.URL.Path})
	case r.URL.Path == base+"terminals/t1/attach":
		protos := []string{TerminalProtocol}
		if g.noProto {
			protos = nil
		}
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: protos})
		if e != nil {
			return
		}
		defer c.CloseNow()
		ctx := r.Context()
		_, b, e := c.Read(ctx)
		var tk map[string]string
		if e != nil || json.Unmarshal(b, &tk) != nil || tk["ticket"] != "tk-"+base+"terminals/t1/tickets" {
			c.Close(websocket.StatusPolicyViolation, "ticket")
			return
		}
		sh := &fakeShell{seq: 1, badClose: g.badClose}
		firstEcho := g.firstEcho
		identify := func(r *terminalReply) {
			r.Version = 1
			r.Session = "t1"
			r.Epoch = strings.Repeat("a", 32)
			r.Request = strings.Repeat("b", 64)
		}
		opened := terminalReply{Status: "running", NextSequence: 1}
		identify(&opened)
		if g.badIdentity == "open" {
			opened.Session = "other"
		}
		ob, _ := json.Marshal(opened)
		c.Write(ctx, websocket.MessageText, ob)
		for {
			_, b, e := c.Read(ctx)
			if e != nil {
				return
			}
			var fr struct {
				Op       string `json:"op"`
				Cursor   uint64 `json:"cursor"`
				Sequence uint64 `json:"sequence"`
				Data     []byte `json:"data"`
			}
			json.Unmarshal(b, &fr)
			res, _ := sh.exchange(ctx, map[string]any{"op": fr.Op, "cursor": fr.Cursor, "sequence": fr.Sequence, "data": fr.Data})
			identify(res)
			kind := websocket.MessageText
			if fr.Op == "read" && len(sh.inputs) == 2 {
				switch g.badIdentity {
				case "session":
					res.Session = "other"
				case "epoch":
					res.Epoch = strings.Repeat("e", 32)
				case "binary":
					kind = websocket.MessageBinary
				case "version":
					res.Version = 2
				case "digest":
					res.Request = ""
				case "lease":
					res.WriterLease = "private-lease"
				}
			}
			rb, _ := json.Marshal(res)
			if firstEcho != "" && fr.Op == "read" && len(sh.inputs) == 2 {
				rb = []byte(firstEcho)
				firstEcho = ""
			}
			c.Write(ctx, kind, rb)
		}
	case r.URL.Path == base+"desktops/d1/attach":
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{DesktopProtocol}})
		if e != nil {
			return
		}
		defer c.CloseNow()
		_, b, e := c.Read(r.Context())
		if e != nil || !strings.Contains(string(b), "tk-"+base+"desktops/d1/tickets") {
			return
		}
		g.rfb.serve(chunked{websocket.NetConn(r.Context(), c, websocket.MessageBinary)})
	default:
		reply(404, map[string]any{"error": "not_found"})
	}
}

// chunked splits writes into messages of at most 64 KiB, as the gateway does.
type chunked struct{ net.Conn }

func (c chunked) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		k := min(len(p), 64<<10)
		w, e := c.Conn.Write(p[:k])
		n += w
		if e != nil {
			return n, e
		}
		p = p[k:]
	}
	return n, nil
}

func newGateway(t *testing.T) (*gateway, string) {
	g := &gateway{t: t, rfb: &rfbServer{w: 320, h: 200, bpp: 32}}
	g.srv = httptest.NewUnstartedServer(http.HandlerFunc(g.handler))
	g.srv.EnableHTTP2 = false
	g.srv.StartTLS()
	t.Cleanup(g.srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: g.srv.Certificate().Raw}), 0o600)
	return g, ca
}

func runWith(t *testing.T, g *gateway, ca string, over map[string]any) (int, Receipt, string) {
	m := map[string]any{"origin": g.srv.URL, "ca": ca, "email": "lab@x.test", "password": "pw-secret", "project": "p1", "machine": "m1",
		"mode": "terminal", "samples": 5, "warmup": 1, "interval_ms": 20}
	for k, v := range over {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	var out bytes.Buffer
	code := run(bytes.NewReader(append(b, '\n')), &out)
	var r Receipt
	if e := json.Unmarshal(out.Bytes(), &r); e != nil {
		t.Fatal(e, out.String())
	}
	return code, r, out.String()
}

func TestEndToEndTerminalAndDesktopReceipts(t *testing.T) {
	g, ca := newGateway(t)
	// Exercise the full 32-bit desktop over multiple 64 KiB messages.
	g.rfb.w, g.rfb.h = maxDesktopWidth, maxDesktopHeight
	code, r, raw := runWith(t, g, ca, nil)
	if code != 0 || !r.Completed || r.Stage != "done" || r.Schema != Schema || r.Mode != "terminal" || r.Session != "t1" {
		t.Fatal(raw)
	}
	if r.CompleteSummary != nil || r.Summary.Count != 5 || len(r.Samples) != 6 || r.Summary.P50NS <= 0 || r.Method != terminalMethod {
		t.Fatal(raw)
	}
	if strings.Contains(raw, "pw-secret") || strings.Contains(raw, "csrf-1") || strings.Contains(raw, "tk-") {
		t.Fatal("secret material in receipt")
	}
	if len(r.Limitations) != len(commonLimits)+len(terminalLimits) {
		t.Fatal("limitations")
	}
	code, r, raw = runWith(t, g, ca, map[string]any{"mode": "desktop", "samples": 4, "warmup": 0})
	if code != 0 || !r.Completed || r.Mode != "desktop" || r.Session != "d1" || r.Summary.Count != 4 || r.Display["width"] != float64(maxDesktopWidth) || r.Display["height"] != float64(maxDesktopHeight) {
		t.Fatal(raw)
	}
	if r.Display["bytes_read"].(float64) < maxDesktopWidth*maxDesktopHeight*4 || r.Method != desktopMethod || r.Revoked == nil || !*r.Revoked {
		t.Fatal(raw)
	}
	if r.CompleteSummary == nil || r.CompleteSummary.Count != 4 || r.CompleteSummary.P50NS < r.Summary.P50NS || r.CompleteSummary.MaxNS < r.Summary.MaxNS {
		t.Fatal(raw)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.creates) != 2 || g.creates[1]["mode"] != "control" || g.tickets[0]["mode"] != "control" || len(g.tickets[1]) != 0 {
		t.Fatal(g.creates, g.tickets)
	}
	spec := g.creates[0]["open_spec"].(map[string]any)
	if spec["rows"] != float64(24) || !strings.HasPrefix(g.creates[0]["key"].(string), "m0-latency-") {
		t.Fatal(g.creates[0])
	}
}

func TestEndToEndFailuresEmitIncompleteReceipts(t *testing.T) {
	g, ca := newGateway(t)
	code, r, raw := runWith(t, g, ca, map[string]any{"password": "wrong"})
	if code != 1 || r.Completed || r.Stage != "login" || !strings.Contains(r.Error, "status 401") || strings.Contains(raw, "wrong") {
		t.Fatal(raw)
	}
	code, r, _ = runWith(t, g, ca, map[string]any{"machine": "m2"})
	if code != 1 || r.Completed || r.Stage != "create" {
		t.Fatal(r)
	}
	code, r, _ = runWith(t, g, filepath.Join(t.TempDir(), "absent.pem"), nil)
	if code != 1 || r.Stage != "login" {
		t.Fatal(r)
	}
	code, r, _ = runWith(t, g, ca, map[string]any{"samples": 0})
	if code != 2 || r.Stage != "configuration" || r.Completed {
		t.Fatal(r)
	}
	g.noProto = true
	code, r, _ = runWith(t, g, ca, nil)
	if code != 1 || r.Stage != "attach" || !strings.Contains(r.Error, "subprotocol") {
		t.Fatal(r)
	}
	g.noProto, g.badClose = false, true
	code, r, _ = runWith(t, g, ca, nil)
	if code != 1 || r.Stage != "close" || r.Error != "terminal close unconfirmed" || len(r.Samples) != 6 {
		t.Fatal(r)
	}
	g.badClose = false
	var out bytes.Buffer
	if run(strings.NewReader(""), &out) != 2 || !strings.Contains(out.String(), "missing configuration") {
		t.Fatal(out.String())
	}
	g.rfb.never = true
	old := sampleDeadline
	sampleDeadline = 200 * time.Millisecond
	defer func() { sampleDeadline = old }()
	code, r, _ = runWith(t, g, ca, map[string]any{"mode": "desktop", "samples": 2})
	if code != 1 || r.Completed || r.Stage != "measure" || !strings.Contains(r.Error, "no update touched the pointer") || r.Revoked == nil || !*r.Revoked {
		t.Fatal(r)
	}
	g.rfb.never, g.noRevoke = false, true
	code, r, _ = runWith(t, g, ca, map[string]any{"mode": "desktop", "samples": 2})
	if code != 1 || r.Completed || r.Stage != "revoke" || r.Revoked == nil || *r.Revoked || r.Summary.Count != 2 {
		t.Fatal(r)
	}
	g.mu.Lock()
	if len(g.revoked) != 2 {
		t.Fatal("desktop revocations", g.revoked)
	}
	g.mu.Unlock()
}

func TestTerminalSampleDeadlineIncludesAckAndEcho(t *testing.T) {
	for _, extra := range []time.Duration{0, time.Nanosecond} {
		now := time.Unix(1, 0)
		sh := &fakeShell{}
		sh.clockAdv = func() {
			// After warmup, b takes half the budget to acknowledge and the rest to echo.
			if len(sh.inputs) == 2 && int(sh.seq) == 2 {
				now = now.Add(sampleDeadline / 2)
			}
			if len(sh.inputs) == 3 {
				now = now.Add(sampleDeadline/2 + extra)
			}
		}
		ts := &termSession{x: sh, now: func() time.Time { return now }, sleep: func(time.Duration) {}}
		out, err := ts.measure(t.Context(), 1, 1, 0)
		if extra == 0 {
			if err != nil || len(out) != 2 || out[1].LatencyNS != int64(sampleDeadline) {
				t.Fatal(out, err)
			}
		} else if err == nil || len(out) != 1 || summarize(out).Count != 0 {
			t.Fatal("late echo accepted", out, err)
		}
	}
}

func TestTerminalDrainRejectsLateQuietRead(t *testing.T) {
	now := time.Unix(1, 0)
	sh := &fakeShell{clockAdv: func() { now = now.Add(sampleDeadline + time.Nanosecond) }}
	ts := &termSession{x: sh, now: func() time.Time { return now }}
	if err := ts.drain(t.Context()); err == nil {
		t.Fatal("late quiet read accepted")
	}
}

func TestDesktopSampleRequiresCompleteFrameWithinDeadline(t *testing.T) {
	t0 := time.Unix(1, 0)
	for _, tc := range []struct {
		name         string
		header, done time.Duration
		ok           bool
	}{
		{"exact", time.Millisecond, sampleDeadline, true},
		{"late pixels", time.Millisecond, sampleDeadline + time.Nanosecond, false},
		{"late header", sampleDeadline + time.Nanosecond, sampleDeadline + time.Millisecond, false},
		{"inverted", time.Millisecond, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			// Receive the pointer event and the next incremental update request.
			go io.Copy(io.Discard, b)
			d := display{conn: a, width: 320, height: 200, now: func() time.Time { return t0 }, events: make(chan update, 1)}
			d.events <- update{started: t0, header: t0.Add(tc.header), done: t0.Add(tc.done), rects: []rect{{100, 100, 1, 1}}}
			var s Sample
			err := d.pointerSample(t.Context(), &s, 100, 100)
			if (err == nil) != tc.ok || tc.ok && (s.LatencyNS != int64(tc.header) || s.CompleteNS != int64(tc.done)) {
				t.Fatal(s, err)
			}
		})
	}
}

func TestDesktopSampleBoundsBlockedPointerWrite(t *testing.T) {
	old := sampleDeadline
	sampleDeadline = 50 * time.Millisecond
	defer func() { sampleDeadline = old }()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	// No peer reads the event. Close the other end if the deadline regresses.
	safety := time.AfterFunc(5*time.Second, func() { b.Close() })
	defer safety.Stop()
	d := display{conn: a, now: time.Now}
	var s Sample
	if err := d.pointerSample(t.Context(), &s, 100, 100); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("write did not time out", err)
	}
}

func TestDesktopSettleRequiresFullQuietWindow(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	const quiet = time.Millisecond
	start := time.Unix(1, 0)
	now := start
	d := display{conn: a, events: make(chan update), quiet: quiet, now: func() time.Time {
		current := now
		now = start.Add(30*time.Second - quiet/2)
		return current
	}}
	if err := d.settle(t.Context(), false); err == nil {
		t.Fatal("quiet interval beyond the settle deadline accepted")
	}
}

func TestDesktopBoundsSetupAndSettleWrites(t *testing.T) {
	for _, stage := range []string{"initial pointer", "full request", "incremental request"} {
		t.Run(stage, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			safety := time.AfterFunc(time.Second, func() { b.Close() })
			defer safety.Stop()
			d := display{conn: a, width: 320, height: 200, now: time.Now, quiet: time.Millisecond}
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			var err error
			if stage == "incremental request" {
				d.events = make(chan update, 1)
				d.events <- update{}
				err = d.settle(ctx, false)
			} else {
				if stage == "full request" {
					go io.CopyN(io.Discard, b, 6) // consume only the initial pointer
				}
				_, err = d.measure(ctx, 0, 1, 0)
			}
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("blocked write did not expire at the parent deadline", err)
			}
		})
	}
}

func TestDesktopWaitsForInitialPixelsBeforeMeasuring(t *testing.T) {
	server := &rfbServer{w: 320, h: 200, bpp: 32, omitInitial: true}
	d, err := pipeDisplay(t, server)
	if err != nil {
		t.Fatal(err)
	}
	d.quiet = 5 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	samples, err := d.measure(ctx, 0, 1, 0)
	server.mu.Lock()
	defer server.mu.Unlock()
	if err == nil || len(samples) != 0 || len(server.pointers) != 1 {
		t.Fatal("measured before initial frame", samples, err, server.pointers)
	}
}

func TestDesktopSetupCountsDistinctPixelsAcrossUpdates(t *testing.T) {
	for _, complete := range []bool{false, true} {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		go io.Copy(io.Discard, b)
		d := display{conn: a, width: 4, height: 2, now: time.Now, events: make(chan update, 4), quiet: 10 * time.Millisecond}
		d.events <- update{}
		d.events <- update{rects: []rect{{0, 0, 3, 2}}}
		d.events <- update{rects: []rect{{0, 0, 3, 2}, {3, 0, 1, 1}}}
		if complete {
			d.events <- update{rects: []rect{{3, 1, 1, 1}}}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		err := d.settle(ctx, true)
		cancel()
		if (err == nil) != complete {
			t.Fatal("initial coverage", complete, err)
		}
	}
}

// The line clear returns one byte, so the first echo must span [1,2).
func TestTerminalRefusesDiscontinuousEcho(t *testing.T) {
	for name, response := range map[string]string{
		"stale":         `{"status":"running","first_offset":0,"next_offset":1,"data":"YQ=="}`,
		"skipped":       `{"status":"running","first_offset":0,"next_offset":3,"data":"YQ=="}`,
		"gap":           `{"status":"running","first_offset":2,"next_offset":2,"data":"YQ=="}`,
		"missing first": `{"status":"running","next_offset":2,"data":"YQ=="}`,
		"fractional":    `{"status":"running","first_offset":0,"next_offset":2.5,"data":"YQ=="}`,
		"duplicate":     `{"status":"running","first_offset":0,"next_offset":1,"next_offset":2,"data":"YQ=="}`,
	} {
		t.Run(name, func(t *testing.T) {
			g, ca := newGateway(t)
			g.firstEcho = `{"version":1,"session_id":"t1","agent_epoch":"` + strings.Repeat("a", 32) + `","request_sha256":"` + strings.Repeat("b", 64) + `",` + response[1:]
			code, r, raw := runWith(t, g, ca, map[string]any{"warmup": 0, "samples": 1})
			if code != 1 || r.Completed || r.Stage != "measure" || len(r.Samples) != 0 || r.Summary.Count != 0 || strings.Contains(raw, "YQ==") {
				t.Fatalf("unexpected receipt: exit=%d completed=%v stage=%s count=%d", code, r.Completed, r.Stage, r.Summary.Count)
			}
		})
	}
}

func TestTerminalReadLimitAndRetainedBoundary(t *testing.T) {
	for _, size := range []int{4096, 4097} {
		sh := &fakeShell{out: bytes.Repeat([]byte("x"), size+1)}
		// Simulate an output buffer that already discarded the first byte.
		ts := termSession{x: retainedShell{sh}, cursor: 1}
		data, err := ts.read(t.Context())
		if size == 4096 {
			if err != nil || len(data) != size || ts.cursor != 4097 {
				t.Fatal(len(data), ts.cursor, err)
			}
		} else if err == nil || data != nil || ts.cursor != 1 {
			t.Fatal("oversized read advanced cursor", ts.cursor)
		}
	}
}

type retainedShell struct{ *fakeShell }

func (s retainedShell) exchange(ctx context.Context, frame map[string]any) (*terminalReply, error) {
	reply, err := s.fakeShell.exchange(ctx, frame)
	if err == nil {
		reply.FirstOffset = new(uint64(1))
	}
	return reply, err
}

func TestTerminalReplyIdentity(t *testing.T) {
	for _, name := range []string{"open", "session", "epoch", "binary", "version", "digest", "lease"} {
		t.Run(name, func(t *testing.T) {
			g, ca := newGateway(t)
			g.badIdentity = name
			code, r, raw := runWith(t, g, ca, map[string]any{"warmup": 0, "samples": 1})
			stage := "measure"
			if name == "open" {
				stage = "attach"
			}
			if code != 1 || r.Completed || r.Stage != stage || len(r.Samples) != 0 || r.Summary.Count != 0 || strings.Contains(raw, "private-lease") {
				t.Fatalf("exit %d stage %s count %d", code, r.Stage, r.Summary.Count)
			}
		})
	}
}

type failedReceipt struct{ received Receipt }

func (f *failedReceipt) Write(b []byte) (int, error) {
	if err := json.Unmarshal(b, &f.received); err != nil {
		return 0, err
	}
	return 0, io.ErrClosedPipe
}

func TestReceiptWriteFailure(t *testing.T) {
	g, ca := newGateway(t)
	line := cfgLine(map[string]any{"origin": g.srv.URL, "ca": ca, "password": "pw-secret", "warmup": 0, "samples": 1, "interval_ms": 20})
	var out failedReceipt
	if code := run(bytes.NewReader(line), &out); code != 1 || !out.received.Completed || out.received.Summary.Count != 1 {
		t.Fatalf("exit %d stage %s", code, out.received.Stage)
	}
}
