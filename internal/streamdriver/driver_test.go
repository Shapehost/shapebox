package streamdriver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/userclient"
)

func spec(kind Kind) Spec {
	return Spec{Kind: kind, Project: testProject, Machine: testMachine, Duration: 120 * time.Millisecond, Interval: 10 * time.Millisecond, StepTimeout: 5 * time.Second, PayloadBytes: 70000, Region: 32}
}

// wantClose is how each kind ends a healthy session.
var wantClose = map[Kind]Close{
	Terminal: {Code: 4000, Reason: "session_ended", Category: "session_ended"},
	Desktop:  ClientClosed,
	File:     {Code: 4000, Reason: "session_ended", Category: "session_ended"},
}

// assertNoSecrets checks that a result carries no ticket, cookie or CSRF token.
func assertNoSecrets(t *testing.T, g *fakeGateway, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range append([]string{fakeCookie, fakeCSRF, "secret"}, g.issued...) {
		if strings.Contains(string(b), s) {
			t.Fatalf("result carries a secret: %s", b)
		}
	}
}

func TestRunDrivesVerifiedSteadyTraffic(t *testing.T) {
	for _, kind := range Kinds {
		t.Run(string(kind), func(t *testing.T) {
			g := newFakeGateway(t)
			r := Run(context.Background(), g.client(t), spec(kind))
			if r.Error != "" || r.IntegrityFailures != 0 {
				t.Fatalf("result %+v", r)
			}
			if r.Steps < 3 || r.Latency.Count() != int64(r.Steps) || r.Bytes <= 0 || r.Seconds <= 0 || r.Kind != kind || r.Started.IsZero() {
				t.Fatalf("steps not recorded: %+v", r)
			}
			if r.Close != wantClose[kind] {
				t.Fatalf("close %+v", r.Close)
			}
			streams := 1
			if kind == File {
				// One stream per transfer: the upload and every download.
				streams = r.Steps
				if r.Bytes != int64(r.Steps)*70000 {
					t.Fatalf("file bytes %d", r.Bytes)
				}
			}
			if r.Streams != streams || r.Closes[r.Close.Category] != streams || len(r.Closes) != 1 {
				t.Fatalf("streams %d closes %v", r.Streams, r.Closes)
			}
			g.mu.Lock()
			if g.attaches != streams || len(g.issued) != streams || len(g.ticketSeen) != streams {
				t.Fatalf("attaches %d tickets %d presented %d", g.attaches, len(g.issued), len(g.ticketSeen))
			}
			for _, tk := range g.issued {
				if !g.ticketSeen[tk] {
					t.Fatal("issued ticket not presented")
				}
			}
			if kind == Desktop && len(g.revoked) != 1 {
				t.Fatal("desktop access not closed")
			}
			if kind == Desktop && g.steps["pointer"] != 0 {
				t.Fatal("view mode sent input")
			}
			g.mu.Unlock()
			assertNoSecrets(t, g, r)
		})
	}
}

func TestDesktopControlModeSendsPointerEachStep(t *testing.T) {
	g := newFakeGateway(t)
	s := spec(Desktop)
	s.DesktopMode = "control"
	r := Run(context.Background(), g.client(t), s)
	if r.Error != "" || r.Steps < 2 || g.steps["pointer"] != r.Steps {
		t.Fatalf("result %+v pointer %d", r, g.steps["pointer"])
	}
}

func TestDesktopRegionClippedToFramebuffer(t *testing.T) {
	g := newFakeGateway(t)
	g.region = [2]uint16{16, 8}
	s := spec(Desktop)
	s.Region = 256
	r := Run(context.Background(), g.client(t), s)
	if r.Error != "" || r.Bytes != int64(r.Steps)*16*8*4 {
		t.Fatalf("result %+v", r)
	}
}

func TestEveryDocumentedCloseCodeAfterTicket(t *testing.T) {
	reasons := DocumentedReasons()
	if len(reasons) != 16 {
		t.Fatalf("documented reasons %d", len(reasons))
	}
	for _, kind := range Kinds {
		for code, reason := range reasons {
			t.Run(fmt.Sprintf("%s/%d_%s", kind, code, reason), func(t *testing.T) {
				g := newFakeGateway(t)
				g.onTicket = &closeSpec{websocket.StatusCode(code), reason}
				r := Run(context.Background(), g.client(t), spec(kind))
				want := Close{Code: code, Reason: reason, Category: reason}
				if r.Error != reason || r.Close != want || !r.Close.Typed() || r.Steps != 0 || r.Closes[reason] != 1 || len(r.Closes) != 1 {
					t.Fatalf("result %+v", r)
				}
				assertNoSecrets(t, g, r)
			})
		}
	}
}

func TestMidStreamTypedClose(t *testing.T) {
	for _, kind := range Kinds {
		for _, c := range []closeSpec{{4403, "revoked"}, {4504, "node_timeout"}, {1001, "server_shutdown"}, {4429, "capacity"}} {
			t.Run(string(kind)+"/"+c.reason, func(t *testing.T) {
				g := newFakeGateway(t)
				g.afterSteps, g.midClose = 2, &c
				s := spec(kind)
				s.Duration = time.Minute
				r := Run(context.Background(), g.client(t), s)
				if r.Error != c.reason || r.Close.Code != int(c.code) || r.Close.Reason != c.reason || r.Steps != 2 {
					t.Fatalf("result %+v", r)
				}
			})
		}
	}
}

func TestMidStreamDisconnectWithoutCloseFrame(t *testing.T) {
	for _, kind := range Kinds {
		t.Run(string(kind), func(t *testing.T) {
			g := newFakeGateway(t)
			g.afterSteps, g.drop = 2, true
			s := spec(kind)
			s.Duration = time.Minute
			r := Run(context.Background(), g.client(t), s)
			want := Close{Code: 1006, Category: "abnormal_1006"}
			if r.Error != "abnormal_1006" || r.Close != want || r.Close.Typed() || r.Steps != 2 || r.IntegrityFailures != 0 {
				t.Fatalf("result %+v", r)
			}
		})
	}
}

func TestUndocumentedOrMismatchedCloseIsNotTyped(t *testing.T) {
	for _, c := range []closeSpec{{4429, "session_ended"}, {4999, "free text from the server"}, {4000, ""}, {1011, "server_error"}} {
		t.Run(fmt.Sprint(c.code), func(t *testing.T) {
			g := newFakeGateway(t)
			g.onTicket = &c
			r := Run(context.Background(), g.client(t), spec(Terminal))
			want := fmt.Sprintf("close_%d", c.code)
			if r.Error != want || r.Close.Category != want || r.Close.Reason != "" || r.Close.Code != int(c.code) || r.Close.Typed() {
				t.Fatalf("result %+v", r)
			}
		})
	}
}

func TestRefusalBeforeUpgrade(t *testing.T) {
	for _, kind := range Kinds {
		t.Run(string(kind), func(t *testing.T) {
			g := newFakeGateway(t)
			g.refuse = 429
			r := Run(context.Background(), g.client(t), spec(kind))
			if r.Error != "refused_http_429" || r.Close.Code != 429 || r.Streams != 0 {
				t.Fatalf("result %+v", r)
			}
		})
	}
}

func TestIntegrityFailures(t *testing.T) {
	cases := map[string]func(g *fakeGateway){
		"corrupt":     func(g *fakeGateway) { g.corrupt = true },
		"gap":         func(g *fakeGateway) { g.gap = true },
		"ack_skew":    func(g *fakeGateway) { g.ackSkew = 1 },
		"wrong_epoch": func(g *fakeGateway) { g.wrongEpoch = true },
	}
	for name, set := range cases {
		for _, kind := range Kinds {
			if name != "corrupt" && kind != Terminal {
				continue
			}
			t.Run(string(kind)+"/"+name, func(t *testing.T) {
				g := newFakeGateway(t)
				set(g)
				s := spec(kind)
				s.StepTimeout = 2 * time.Second
				r := Run(context.Background(), g.client(t), s)
				if r.Error != "integrity" || r.IntegrityFailures != 1 {
					t.Fatalf("result %+v", r)
				}
				wantSteps := 0
				if kind == File {
					wantSteps = 1 // the upload verified; its download did not
				}
				if r.Steps != wantSteps {
					t.Fatalf("steps %d", r.Steps)
				}
			})
		}
	}
}

func TestTerminalEchoMissingTimesOut(t *testing.T) {
	g := newFakeGateway(t)
	g.corrupt = true
	s := spec(Terminal)
	s.StepTimeout = time.Second
	start := time.Now()
	r := Run(context.Background(), g.client(t), s)
	// A corrupted echo is never found: the step waits its whole bound.
	if r.Error != "integrity" || time.Since(start) < 900*time.Millisecond {
		t.Fatalf("result %+v after %s", r, time.Since(start))
	}
}

func TestStreamEndMustBeSessionEnded(t *testing.T) {
	for _, kind := range []Kind{Terminal, File} {
		t.Run(string(kind), func(t *testing.T) {
			g := newFakeGateway(t)
			g.endClose = &closeSpec{4503, "node_unavailable"}
			r := Run(context.Background(), g.client(t), spec(kind))
			wantSteps := 1
			if kind == File {
				wantSteps = 0 // the upload's stream already ended wrongly
			}
			if r.Error != "node_unavailable" || r.Close.Category != "node_unavailable" || r.Steps < wantSteps {
				t.Fatalf("result %+v", r)
			}
		})
	}
}

func TestStepTimeout(t *testing.T) {
	for _, kind := range Kinds {
		t.Run(string(kind), func(t *testing.T) {
			g := newFakeGateway(t)
			g.afterSteps, g.stall = 1, true
			s := spec(kind)
			s.StepTimeout, s.Duration = time.Second, time.Minute
			r := Run(context.Background(), g.client(t), s)
			if r.Error != "timeout" || r.Steps != 1 {
				t.Fatalf("result %+v", r)
			}
		})
	}
}

func TestTerminalCreateOutcomes(t *testing.T) {
	g := newFakeGateway(t)
	g.resuming = true
	if r := Run(context.Background(), g.client(t), spec(Terminal)); r.Error != "resuming" || g.creates["terminals"] != 1 {
		t.Fatalf("resuming: %+v creates %d", r, g.creates["terminals"])
	}
	g = newFakeGateway(t)
	g.dropCreate = true
	r := Run(context.Background(), g.client(t), spec(Terminal))
	if r.Error != "" || len(g.keys) != 2 || g.keys[0] != g.keys[1] || len(g.keys[0]) != 32 {
		t.Fatalf("lost reply retry: %+v keys %v", r, g.keys)
	}
	g = newFakeGateway(t)
	g.openStatus = "exited"
	if r := Run(context.Background(), g.client(t), spec(Terminal)); r.Error != "session_ended_early" {
		t.Fatalf("exited: %+v", r)
	}
	g = newFakeGateway(t)
	g.openStatus = "bad"
	if r := Run(context.Background(), g.client(t), spec(Terminal)); r.Error != "protocol" {
		t.Fatalf("bad open: %+v", r)
	}
}

func TestCleanupFailures(t *testing.T) {
	g := newFakeGateway(t)
	g.failRelease = true
	if r := Run(context.Background(), g.client(t), spec(File)); r.Error != "release_failed" || r.Steps != 1 {
		t.Fatalf("release: %+v", r)
	}
	g = newFakeGateway(t)
	g.badCommit = true
	if r := Run(context.Background(), g.client(t), spec(File)); r.Error != "integrity" || r.IntegrityFailures != 1 {
		t.Fatalf("commit: %+v", r)
	}
	g = newFakeGateway(t)
	g.failRevoke = true
	if r := Run(context.Background(), g.client(t), spec(Desktop)); r.Error != "revoke_failed" || r.Steps < 1 || r.Close != ClientClosed {
		t.Fatalf("revoke: %+v", r)
	}
	// A revoke failure never hides the stream's own failure.
	g = newFakeGateway(t)
	g.failRevoke, g.onTicket = true, &closeSpec{4429, "capacity"}
	if r := Run(context.Background(), g.client(t), spec(Desktop)); r.Error != "capacity" {
		t.Fatalf("revoke after close: %+v", r)
	}
}

func TestContextEndDuringRequestIsNotTransport(t *testing.T) {
	for _, kind := range Kinds {
		g := newFakeGateway(t)
		g.slowCreate = 300 * time.Millisecond
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		r := Run(ctx, g.client(t), spec(kind))
		cancel()
		if r.Error != "timeout" {
			t.Fatalf("%s: %+v", kind, r)
		}
		g = newFakeGateway(t)
		g.slowCreate = 300 * time.Millisecond
		ctx, cancel = context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		if r = Run(ctx, g.client(t), spec(kind)); r.Error != "canceled" {
			t.Fatalf("%s: %+v", kind, r)
		}
	}
}

func TestTerminalCreateRefusalNotRetried(t *testing.T) {
	g := newFakeGateway(t)
	g.refuseTerm = true
	if r := Run(context.Background(), g.client(t), spec(Terminal)); r.Error != "api_conflict" || g.creates["terminals"] != 1 {
		t.Fatalf("result %+v creates %d", r, g.creates["terminals"])
	}
}

func TestAPIRefusalCategory(t *testing.T) {
	g := newFakeGateway(t)
	s := spec(Terminal)
	s.Project = strings.Repeat("c", 32) // the fake answers 404 not_found
	if r := Run(context.Background(), g.client(t), s); r.Error != "api_not_found" {
		t.Fatalf("result %+v", r)
	}
}

func TestCancelEndsSessionCleanly(t *testing.T) {
	for _, kind := range Kinds {
		t.Run(string(kind), func(t *testing.T) {
			g := newFakeGateway(t)
			client := g.client(t)
			// A clean close is guaranteed between steps. Keep the next step
			// beyond the deadline so cancellation cannot race its socket I/O.
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			s := spec(kind)
			s.Duration, s.Interval = time.Minute, 5*time.Second
			r := Run(ctx, client, s)
			if r.Steps < 1 {
				t.Fatalf("result %+v", r)
			}
			switch kind {
			case Terminal, Desktop:
				// The driver still ends the session the normal way.
				if r.Error != "canceled" && r.Error != "timeout" || r.Close != wantClose[kind] {
					t.Fatalf("result %+v", r)
				}
			case File:
				if r.Error != "canceled" && r.Error != "timeout" {
					t.Fatalf("result %+v", r)
				}
			}
		})
	}
}

func TestSpecValidation(t *testing.T) {
	ok := spec(Terminal)
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	d := Spec{Kind: File, Project: "p", Machine: "m", Duration: time.Second}
	if err := d.Validate(); err != nil || d.Interval != time.Second || d.StepTimeout != 15*time.Second || d.PayloadBytes != 64<<10 || d.Region != 64 || d.DesktopMode != "view" || d.MaxTransfers != 32 {
		t.Fatalf("defaults %+v %v", d, err)
	}
	bad := []func(s *Spec){
		func(s *Spec) { s.Kind = "preview" },
		func(s *Spec) { s.Project = "" },
		func(s *Spec) { s.Machine = "" },
		func(s *Spec) { s.Duration = 0 },
		func(s *Spec) { s.Duration = MaxTerminalSession + time.Second },
		func(s *Spec) { s.Interval = MaxInterval + time.Millisecond },
		func(s *Spec) { s.Interval = -1 },
		func(s *Spec) { s.StepTimeout = 999 * time.Millisecond },
		func(s *Spec) { s.StepTimeout = 5*time.Minute + 1 },
		func(s *Spec) { s.PayloadBytes = MaxPayloadBytes + 1 },
		func(s *Spec) { s.PayloadBytes = -1 },
		func(s *Spec) { s.Region = MaxRegion + 1 },
		func(s *Spec) { s.Region = -1 },
		func(s *Spec) { s.DesktopMode = "android" },
		func(s *Spec) { s.Kind, s.Duration = Desktop, MaxDesktopSession+time.Second },
		func(s *Spec) { s.MaxTransfers = 1 },
		func(s *Spec) { s.MaxTransfers = MaxTransfers + 1 },
	}
	for i, mutate := range bad {
		s := spec(Terminal)
		mutate(&s)
		if s.Validate() == nil {
			t.Fatalf("case %d accepted", i)
		}
		if r := Run(context.Background(), nil, s); r.Error != "invalid_spec" {
			t.Fatalf("case %d ran: %+v", i, r)
		}
	}
	// Edges that stay valid.
	for _, mutate := range []func(s *Spec){
		func(s *Spec) { s.Duration = MaxTerminalSession },
		func(s *Spec) { s.Interval = MaxInterval },
		func(s *Spec) { s.StepTimeout = time.Second },
		func(s *Spec) { s.StepTimeout = 5 * time.Minute },
		func(s *Spec) { s.PayloadBytes = MaxPayloadBytes },
		func(s *Spec) { s.Region = MaxRegion },
		func(s *Spec) { s.Kind, s.Duration = File, 3*time.Hour },
		func(s *Spec) { s.Kind, s.Duration = Desktop, MaxDesktopSession },
		func(s *Spec) { s.MaxTransfers = 2 },
		func(s *Spec) { s.MaxTransfers = MaxTransfers },
	} {
		s := spec(Terminal)
		mutate(&s)
		if err := s.Validate(); err != nil {
			t.Fatalf("edge refused: %+v", s)
		}
	}
}

func TestTerminalSpecFitsLifetime(t *testing.T) {
	for _, d := range []time.Duration{time.Second, 10 * time.Minute, MaxTerminalSession} {
		s := terminalSpec(d)
		if s.Validate() != nil || time.Duration(s.MaxLifetimeMS)*time.Millisecond < d+time.Minute || s.IdleTimeoutMS > s.MaxLifetimeMS {
			t.Fatalf("%s: %+v", d, s)
		}
	}
	if s := terminalSpec(time.Second); s.MaxLifetimeMS != int((3*time.Minute+time.Second)/time.Millisecond) || s.IdleTimeoutMS != int((3*time.Minute+time.Second)/time.Millisecond) {
		t.Fatalf("short: %+v", s)
	}
	if s := terminalSpec(59 * time.Minute); s.MaxLifetimeMS != 3600000 || s.Validate() != nil {
		t.Fatalf("capped: %+v", s)
	}
	if s := terminalSpec(MaxTerminalSession); s.MaxLifetimeMS != int(58*time.Minute/time.Millisecond) || s.IdleTimeoutMS != 300000 || s.Cols < 40 {
		t.Fatalf("long: %+v", s)
	}
}

func TestReadClose(t *testing.T) {
	cases := []struct {
		err  error
		want Close
		ok   bool
	}{
		{nil, Close{}, false},
		{context.DeadlineExceeded, Close{}, false},
		{fmt.Errorf("read: %w", context.Canceled), Close{}, false},
		// coder/websocket closes the socket when a read's context expires.
		{fmt.Errorf("read: %w: %w", context.DeadlineExceeded, net.ErrClosed), Close{}, false},
		{errors.New("local check"), Close{}, false},
		{userclient.ErrStreamDial, Close{Category: "dial_failed"}, true},
		{fmt.Errorf("x: %w", io.EOF), Close{Code: 1006, Category: "abnormal_1006"}, true},
		{io.ErrUnexpectedEOF, Close{Code: 1006, Category: "abnormal_1006"}, true},
		{net.ErrClosed, Close{Code: 1006, Category: "abnormal_1006"}, true},
		{&net.OpError{Op: "read", Err: errors.New("reset")}, Close{Code: 1006, Category: "abnormal_1006"}, true},
		{&userclient.StreamRefusedError{Status: 403, Code: "terminal_denied"}, Close{Code: 403, Category: "refused_http_403"}, true},
		{fmt.Errorf("received close frame: %w", websocket.CloseError{Code: 4410, Reason: "ticket_expired"}), Close{Code: 4410, Reason: "ticket_expired", Category: "ticket_expired"}, true},
		{websocket.CloseError{Code: 4411, Reason: "ticket_expired"}, Close{Code: 4411, Category: "close_4411"}, true},
		{websocket.CloseError{Code: 1000}, Close{Code: 1000, Category: "close_1000"}, true},
	}
	for i, c := range cases {
		got, ok := ReadClose(c.err)
		if got != c.want || ok != c.ok {
			t.Fatalf("case %d: %+v %v", i, got, ok)
		}
	}
	if !(Close{Code: 4429, Reason: "capacity", Category: "capacity"}).Typed() || (Close{Code: 4428, Category: "capacity"}).Typed() || ClientClosed.Typed() {
		t.Fatal("typed")
	}
}

func TestHistogram(t *testing.T) {
	var h Histogram
	if !math.IsNaN(h.Quantile(0.5)) || h.Count() != 0 {
		t.Fatal("empty")
	}
	for _, v := range []float64{0.0005, 0.001, 0.003, 0.2, 0.2, 40} {
		h.Observe(v)
	}
	if len(h.Counts) != len(Bounds)+1 || h.Count() != 6 || h.Max != 40 || math.Abs(h.Sum-40.4045) > 1e-9 {
		t.Fatalf("%+v", h)
	}
	if h.Counts[0] != 2 || h.Counts[2] != 1 || h.Counts[7] != 2 || h.Counts[len(Bounds)] != 1 {
		t.Fatalf("buckets %v", h.Counts)
	}
	if q := h.Quantile(0.5); q != 0.005 {
		t.Fatalf("p50 %v", q)
	}
	if q := h.Quantile(0.8); q != 0.25 {
		t.Fatalf("p80 %v", q)
	}
	if q := h.Quantile(1); q != 40 {
		t.Fatalf("p100 %v", q)
	}
	if q := h.Quantile(0); q != 0.001 {
		t.Fatalf("p0 %v", q)
	}
	var small Histogram
	small.Observe(0.03)
	if small.Quantile(0.99) != 0.03 {
		t.Fatalf("bucket bound above the maximum: %v", small.Quantile(0.99))
	}
	var m Histogram
	m.Merge(Histogram{Counts: []int64{1}})
	if m.Count() != 0 {
		t.Fatal("malformed merged")
	}
	m.Merge(h)
	m.Merge(small)
	if m.Count() != 7 || m.Max != 40 || math.Abs(m.Sum-40.4345) > 1e-9 || m.Counts[5] != 1 {
		t.Fatalf("merge %+v", m)
	}
	small.Merge(h)
	if small.Max != 40 {
		t.Fatal("merge max")
	}
}

func TestServerContractViolations(t *testing.T) {
	cases := []struct {
		name  string
		kind  Kind
		set   func(g *fakeGateway)
		want  string
		steps int
	}{
		{"next_offset_skew", Terminal, func(g *fakeGateway) { g.skewNext = true }, "integrity", 0},
		{"wrong_session", Terminal, func(g *fakeGateway) { g.wrongSess = true }, "protocol", 0},
		{"close_still_running", Terminal, func(g *fakeGateway) { g.closeAnswer = "running" }, "protocol", -1},
		{"closed_without_flag", Terminal, func(g *fakeGateway) { g.closeAnswer = "noflag" }, "protocol", -1},
		{"rfb_version", Desktop, func(g *fakeGateway) { g.badVersion = true }, "protocol", 0},
		{"long_name", Desktop, func(g *fakeGateway) { g.longName = true }, "protocol", 0},
		{"rect_outside", Desktop, func(g *fakeGateway) { g.rectOutside = true }, "integrity", 0},
		{"colour_map", Desktop, func(g *fakeGateway) { g.colourMap = true }, "protocol", 0},
		{"wrong_receipt", File, func(g *fakeGateway) { g.badReceipt = true }, "integrity", 1},
		{"put_receipt", File, func(g *fakeGateway) { g.putReceipt = true }, "integrity", 0},
		{"no_receipt", File, func(g *fakeGateway) { g.noReceipt = true }, "integrity", 1},
		{"put_phase", File, func(g *fakeGateway) { g.putPrepared = true }, "protocol", 0},
		{"extra_data", File, func(g *fakeGateway) { g.extraData = true }, "protocol", 0},
		{"read_closed_without_flag", Terminal, func(g *fakeGateway) { g.readNoFlag = true }, "protocol", 0},
		{"pixel_format", Desktop, func(g *fakeGateway) { g.badPixel = true }, "protocol", 0},
		{"encoding", Desktop, func(g *fakeGateway) { g.badEncoding = true }, "integrity", 0},
		{"text_frame", Desktop, func(g *fakeGateway) { g.textFrame = true }, "protocol", 0},
		{"status_binding", File, func(g *fakeGateway) { g.skewStatus = true }, "integrity", 0},
		{"upload_status", File, func(g *fakeGateway) { g.putStreamed = true }, "integrity", 0},
		{"release_phase", File, func(g *fakeGateway) { g.releasing = true }, "release_failed", 1},
		{"commit_phase", File, func(g *fakeGateway) { g.commitLate = true }, "integrity", 0},
		{"first_offset_skew", Terminal, func(g *fakeGateway) { g.firstSkew = true }, "integrity", 0},
		{"status_descriptor", File, func(g *fakeGateway) { g.skewDesc = true }, "integrity", 0},
		{"overlapping_rects", Desktop, func(g *fakeGateway) { g.overlap = true }, "integrity", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := newFakeGateway(t)
			c.set(g)
			r := Run(context.Background(), g.client(t), spec(c.kind))
			if r.Error != c.want || (c.steps >= 0 && r.Steps != c.steps) || (c.want == "integrity") != (r.IntegrityFailures == 1) {
				t.Fatalf("result %+v", r)
			}
		})
	}
}

func TestFileTransfersCappedAndPaced(t *testing.T) {
	g := newFakeGateway(t)
	s := spec(File)
	s.Duration, s.Interval, s.MaxTransfers = 400*time.Millisecond, time.Millisecond, 3
	start := time.Now()
	r := Run(context.Background(), g.client(t), s)
	// One upload and two downloads, the downloads paced Duration/2 apart.
	if r.Error != "" || r.Steps != 3 || r.Streams != 3 || len(g.xfers) != 3 || time.Since(start) < 190*time.Millisecond || time.Since(start) > 2*time.Second {
		t.Fatalf("result %+v transfers %d after %s", r, len(g.xfers), time.Since(start))
	}
	// A short session ends at its duration before the cap.
	g = newFakeGateway(t)
	s.Duration, s.Interval, s.MaxTransfers = 50*time.Millisecond, 20*time.Millisecond, 512
	if r = Run(context.Background(), g.client(t), s); r.Error != "" || r.Steps < 2 || r.Steps > 5 {
		t.Fatalf("result %+v", r)
	}
}

func TestTerminalTokenSplitAcrossReads(t *testing.T) {
	for _, noise := range []int{0, 180} {
		// With 180 bytes of noise, the window is trimmed while the first
		// step's token is part read: a shorter window loses it.
		g := newFakeGateway(t)
		g.chunk, g.noise = 5, noise
		r := Run(context.Background(), g.client(t), spec(Terminal))
		if r.Error != "" || r.Steps < 2 {
			t.Fatalf("noise %d: result %+v", noise, r)
		}
	}
}

func TestDesktopCapLeavesMarginUnderServerLifetime(t *testing.T) {
	// internal/machines/desktop.go: a desktop session lives at most 30
	// minutes from its creation; keep 5 minutes for setup and the last step.
	if MaxDesktopSession+5*time.Minute > 30*time.Minute {
		t.Fatalf("desktop cap %v", MaxDesktopSession)
	}
}

func TestFailedTransfersAreReleased(t *testing.T) {
	for name, set := range map[string]func(g *fakeGateway){
		"drop":    func(g *fakeGateway) { g.afterSteps, g.drop = 1, true },
		"corrupt": func(g *fakeGateway) { g.corrupt = true },
	} {
		t.Run(name, func(t *testing.T) {
			g := newFakeGateway(t)
			set(g)
			s := spec(File)
			s.Duration = time.Minute
			r := Run(context.Background(), g.client(t), s)
			if r.Error == "" {
				t.Fatalf("result %+v", r)
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			// The upload committed; the failed download was released.
			if len(g.xfers) != 2 || len(g.released) != 1 {
				t.Fatalf("transfers %d released %v", len(g.xfers), g.released)
			}
			for id, x := range g.xfers {
				if x.t.Input.Action == "get" && !g.released[id] {
					t.Fatal("failed download not released")
				}
			}
		})
	}
}

func TestCancelDuringStalledStepIsCanceled(t *testing.T) {
	for _, kind := range []Kind{Desktop, File} {
		t.Run(string(kind), func(t *testing.T) {
			g := newFakeGateway(t)
			g.afterSteps, g.stall = 1, true
			s := spec(kind)
			s.Duration, s.StepTimeout = time.Minute, 5*time.Second
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			// The second step stalls for 1.5 s; cancel well inside it.
			time.AfterFunc(400*time.Millisecond, cancel)
			if r := Run(ctx, g.client(t), s); r.Error != "canceled" || r.Steps != 1 {
				t.Fatalf("result %+v", r)
			}
		})
	}
}

func TestTerminalEchoReadDeadline(t *testing.T) {
	for _, tc := range []struct {
		name         string
		step, caller time.Duration
		want         string
		failures     int
	}{
		{"step", time.Second, 5 * time.Second, "integrity", 1},
		{"caller", 5 * time.Second, time.Second, "timeout", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newFakeGateway(t)
			g.holdRead = make(chan struct{})
			s := spec(Terminal)
			s.StepTimeout = tc.step
			client := g.client(t)
			ctx, cancel := context.WithTimeout(t.Context(), tc.caller)
			defer cancel()
			r := Run(ctx, client, s)
			select {
			case <-g.holdRead:
			default:
				t.Fatal("deadline expired before acknowledged input was polled")
			}
			if r.Error != tc.want || r.IntegrityFailures != tc.failures || r.Steps != 0 || r.Bytes != 0 {
				t.Fatalf("result %+v", r)
			}
		})
	}
}

func TestTerminalLostEchoIsIntegrity(t *testing.T) {
	g := newFakeGateway(t)
	g.noEcho = true
	s := spec(Terminal)
	s.StepTimeout = time.Second
	if r := Run(context.Background(), g.client(t), s); r.Error != "integrity" || r.IntegrityFailures != 1 || r.Steps != 0 {
		t.Fatalf("result %+v", r)
	}
}

func TestTerminalCancelWhileAwaitingEchoIsCanceled(t *testing.T) {
	// The acknowledged input never echoes, so the step polls; a long pause
	// makes the cancel land inside it. Ending the run is not a lost echo.
	defer func(p time.Duration) { emptyReadPause = p }(emptyReadPause)
	emptyReadPause = 3 * time.Second
	g := newFakeGateway(t)
	g.noEcho = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(400*time.Millisecond, cancel)
	if r := Run(ctx, g.client(t), spec(Terminal)); r.Error != "canceled" || r.IntegrityFailures != 0 || r.Steps != 0 {
		t.Fatalf("result %+v", r)
	}
}

// Lose the reply only after the gateway has applied the action.
type lostFileReply struct {
	Client
	action   string
	lostID   string
	releases []string
}

func (c *lostFileReply) FileTransferAction(ctx context.Context, project, machine, id, action string) (userclient.FileTransfer, error) {
	if action == "release" {
		c.releases = append(c.releases, id)
	}
	out, err := c.Client.FileTransferAction(ctx, project, machine, id, action)
	if err == nil && action == c.action {
		c.lostID = id
		return userclient.FileTransfer{}, io.ErrUnexpectedEOF
	}
	return out, err
}

func TestFileLostActionReply(t *testing.T) {
	for _, action := range []string{"prepare", "commit", "release"} {
		t.Run(action, func(t *testing.T) {
			g := newFakeGateway(t)
			c := &lostFileReply{Client: g.client(t), action: action}
			r := Run(context.Background(), c, spec(File))
			if r.Error == "" || c.lostID == "" || len(c.releases) != 1 || c.releases[0] != c.lostID {
				t.Fatalf("error=%q lost=%q releases=%q", r.Error, c.lostID, c.releases)
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			if !g.released[c.lostID] {
				t.Fatal("admitted transfer not released")
			}
			if action == "commit" && len(g.files) != 1 {
				t.Fatal("lost commit reply changed published file count")
			}
			if action == "release" && (r.Error != "release_failed" || r.Steps != 1) {
				t.Fatalf("unconfirmed release: %+v", r)
			}
		})
	}
}
