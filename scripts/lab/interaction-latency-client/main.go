// Lab-only client that measures terminal keystroke-echo latency and desktop
// pointer-to-frame latency through the product's browser routes (M0-11,
// INS-18). It reads one JSON configuration line on stdin, so the password is
// never in argv, and prints one receipt (m0-interaction-latency/v1) on stdout.
// Credentials, terminal bytes and framebuffer pixels stay in memory.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	Schema           = "m0-interaction-latency/v1"
	TerminalProtocol = "shapebox-terminal-v1"
	DesktopProtocol  = "shapebox-desktop-v1"
	maxSamples       = 2000
	maxWarmup        = 100
	clearEvery       = 40
	terminalLifetime = time.Hour
	pointerBox       = 32
	pointerOffset    = 120
	desktopQuiet     = 150 * time.Millisecond
	minDesktopWidth  = 2*pointerOffset + 1
	maxDesktopWidth  = 1280
	maxDesktopHeight = 800
)

// sampleDeadline bounds each sample, drain and frame exchange (tests shorten it).
var sampleDeadline = 5 * time.Second

var safeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

type config struct {
	Origin     string `json:"origin"`
	CA         string `json:"ca"`
	Email      string `json:"email"`
	Password   string `json:"password"`
	Project    string `json:"project"`
	Machine    string `json:"machine"`
	Mode       string `json:"mode"`
	Samples    int    `json:"samples"`
	Warmup     *int   `json:"warmup,omitempty"`
	IntervalMS int    `json:"interval_ms"`
}

func parseConfig(line []byte) (config, error) {
	var c config
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(&struct{}{}) != io.EOF {
		return c, errors.New("configuration is not one JSON object with known fields")
	}
	if !strings.HasPrefix(c.Origin, "https://") || strings.ContainsAny(c.Origin[len("https://"):], "/?#@ ") || len(c.Origin) == len("https://") {
		return c, errors.New("origin must be https://host[:port] with no path")
	}
	if c.CA == "" || c.Email == "" || c.Password == "" {
		return c, errors.New("ca, email and password are required")
	}
	if !safeID.MatchString(c.Project) || !safeID.MatchString(c.Machine) {
		return c, errors.New("project and machine must be plain identifiers")
	}
	if c.Mode != "terminal" && c.Mode != "desktop" {
		return c, errors.New("mode must be terminal or desktop")
	}
	if c.Samples < 1 || c.Samples > maxSamples {
		return c, fmt.Errorf("samples must be 1..%d", maxSamples)
	}
	if c.Warmup == nil {
		w := 3
		c.Warmup = &w
	}
	if *c.Warmup < 0 || *c.Warmup > maxWarmup {
		return c, fmt.Errorf("warmup must be 0..%d", maxWarmup)
	}
	if c.IntervalMS == 0 {
		c.IntervalMS = 200
	}
	if c.IntervalMS < 20 || c.IntervalMS > 10000 {
		return c, errors.New("interval_ms must be 20..10000")
	}
	return c, nil
}

// Sample is one timed interaction. LatencyNS is the measured value; the other
// fields disclose how it was observed.
type Sample struct {
	Index      int       `json:"index"`
	Warmup     bool      `json:"warmup"`
	LatencyNS  int64     `json:"latency_ns"`
	AckNS      int64     `json:"ack_ns,omitempty"`
	Polls      int       `json:"polls,omitempty"`
	LastPollNS int64     `json:"last_poll_ns,omitempty"`
	CompleteNS int64     `json:"complete_ns,omitempty"`
	Updates    int       `json:"updates,omitempty"`
	Cycle      *rfbCycle `json:"rfb_cycle,omitempty"`
}

// One pointer move through the end of its post-interval settle.
type rfbCycle struct {
	ElapsedNS int64 `json:"elapsed_ns"`
	Updates   int64 `json:"updates"`
	Bytes     int64 `json:"update_bytes"`
}

type Summary struct {
	Count int   `json:"count"`
	MinNS int64 `json:"min_ns"`
	P50NS int64 `json:"p50_ns"`
	P90NS int64 `json:"p90_ns"`
	P99NS int64 `json:"p99_ns"`
	MaxNS int64 `json:"max_ns"`
}

// percentile uses the nearest-rank method on sorted values.
func percentile(sorted []int64, p int) int64 {
	if len(sorted) == 0 {
		return 0
	}
	rank := (p*len(sorted) + 99) / 100
	if rank < 1 {
		rank = 1
	}
	return sorted[rank-1]
}

func summarize(samples []Sample) Summary {
	return summarizeBy(samples, func(s Sample) int64 { return s.LatencyNS })
}

func summarizeBy(samples []Sample, value func(Sample) int64) Summary {
	var v []int64
	for _, s := range samples {
		if !s.Warmup {
			v = append(v, value(s))
		}
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	if len(v) == 0 {
		return Summary{}
	}
	return Summary{Count: len(v), MinNS: v[0], P50NS: percentile(v, 50), P90NS: percentile(v, 90), P99NS: percentile(v, 99), MaxNS: v[len(v)-1]}
}

type Receipt struct {
	CompleteSummary *Summary       `json:"complete_summary,omitempty"`
	Schema          string         `json:"schema"`
	Mode            string         `json:"mode"`
	Completed       bool           `json:"completed"`
	Stage           string         `json:"stage"`
	Error           string         `json:"error,omitempty"`
	Origin          string         `json:"origin"`
	Project         string         `json:"project"`
	Machine         string         `json:"machine"`
	Session         string         `json:"session,omitempty"`
	Revoked         *bool          `json:"session_revoked,omitempty"`
	Client          map[string]any `json:"client"`
	Requested       int            `json:"samples_requested"`
	Warmup          int            `json:"warmup"`
	IntervalMS      int            `json:"interval_ms"`
	StartedAt       string         `json:"started_at"`
	FinishedAt      string         `json:"finished_at,omitempty"`
	Samples         []Sample       `json:"samples"`
	Summary         Summary        `json:"summary"`
	Display         map[string]any `json:"display,omitempty"`
	Method          string         `json:"method"`
	Limitations     []string       `json:"limitations"`
}

var terminalMethod = "Each sample sends one printable byte as a terminal input frame and then polls read frames back to back until that byte appears in the output. latency_ns runs from just before the input frame is written to the read response that contains the echo; ack_ns is the input frame round trip; last_poll_ns is the final read round trip, which bounds the polling resolution."
var desktopMethod = "Each sample moves the pointer to the other of two fixed points with one PointerEvent while one incremental FramebufferUpdateRequest is outstanding. latency_ns runs from just before the event is written to the header of the first FramebufferUpdate with a nonempty rectangle intersecting the square extending 32 px in each direction from the new pointer position; complete_ns is when that update's pixels were fully read."
var commonLimits = []string{
	"Client-observed latency over the product route (browser route, gateway, node, guest). It excludes browser rendering and display refresh.",
	"Measured from one client host; the client-to-gateway network path is part of every sample and is not separated.",
	"Not a latency SLO and not a capacity figure (D-06).",
}
var terminalLimits = []string{"The guest shell must echo input. The echo is matched by byte value, so output from other guest processes during a sample can end it early."}
var desktopLimits = []string{
	"Relies on the guest VNC server drawing the cursor into the framebuffer, which it does when the client has no Cursor pseudo-encoding (the gateway rewrites SetEncodings to Raw only). Another screen change inside the box can end a sample early.",
	"The gateway paces the desktop stream at 2 MiB/s; large concurrent updates delay the measured frame.",
}

func main() {
	os.Exit(invoke(os.Args[1:], os.Stdin, os.Stdout))
}

func run(stdin io.Reader, stdout io.Writer) int {
	started := time.Now().UTC()
	scan := bufio.NewScanner(stdin)
	scan.Buffer(make([]byte, 4096), 16384)
	r := Receipt{Schema: Schema, Stage: "configuration", StartedAt: started.Format(time.RFC3339Nano), Samples: []Sample{}, Limitations: []string{},
		Client: map[string]any{"go": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH, "clock": "monotonic"}}
	emit := func(code int) int {
		r.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
		if err := json.NewEncoder(stdout).Encode(r); err != nil {
			return 1
		}
		return code
	}
	if !scan.Scan() {
		r.Error = "missing configuration line"
		return emit(2)
	}
	cfg, e := parseConfig(scan.Bytes())
	if e != nil {
		r.Error = e.Error()
		return emit(2)
	}
	r.Mode, r.Origin, r.Project, r.Machine = cfg.Mode, cfg.Origin, cfg.Project, cfg.Machine
	r.Requested, r.Warmup, r.IntervalMS = cfg.Samples, *cfg.Warmup, cfg.IntervalMS
	r.Limitations = append(r.Limitations, commonLimits...)
	budget := time.Duration(cfg.Samples+*cfg.Warmup)*(time.Duration(cfg.IntervalMS)*time.Millisecond+sampleDeadline) + 2*time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	r.Stage = "login"
	c, e := login(ctx, cfg)
	if e != nil {
		r.Error = e.Error()
		return emit(1)
	}
	var samples []Sample
	if cfg.Mode == "terminal" {
		r.Method = terminalMethod
		r.Limitations = append(r.Limitations, terminalLimits...)
		samples, e = c.terminal(ctx, &r)
	} else {
		r.Method = desktopMethod
		r.Limitations = append(r.Limitations, desktopLimits...)
		samples, e = c.desktop(ctx, &r)
	}
	if samples != nil {
		r.Samples = samples
	}
	r.Summary = summarize(r.Samples)
	if cfg.Mode == "desktop" {
		complete := summarizeBy(r.Samples, func(s Sample) int64 { return s.CompleteNS })
		r.CompleteSummary = &complete
	}
	if e == nil && r.Revoked != nil && !*r.Revoked {
		r.Stage, e = "revoke", errors.New("desktop session revocation failed")
	}
	if e != nil {
		r.Error = e.Error()
		return emit(1)
	}
	if r.Summary.Count != cfg.Samples {
		r.Error = "measured sample count differs from the request"
		return emit(1)
	}
	r.Stage, r.Completed = "done", true
	return emit(0)
}

type client struct {
	cfg  config
	http *http.Client
	csrf string
}

func login(ctx context.Context, cfg config) (*client, error) {
	pem, e := os.ReadFile(cfg.CA)
	if e != nil {
		return nil, errors.New("cannot read CA file")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("CA file holds no certificate")
	}
	jar, _ := cookiejar.New(nil)
	c := &client{cfg: cfg, http: &http.Client{Timeout: 10 * time.Second, Jar: jar,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}}
	var out struct {
		CSRF string `json:"csrf"`
	}
	if e := c.request(ctx, "/v1/login", map[string]string{"email": cfg.Email, "password": cfg.Password}, 200, &out); e != nil {
		return nil, e
	}
	if out.CSRF == "" {
		return nil, errors.New("login returned no csrf token")
	}
	c.csrf = out.CSRF
	return c, nil
}

func (c *client) request(ctx context.Context, path string, body any, want int, out any) error {
	return c.call(ctx, http.MethodPost, path, body, want, out)
}

func (c *client) call(ctx context.Context, method, path string, body any, want int, out any) error {
	var payload io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return e
		}
		payload = bytes.NewReader(b)
	}
	q, e := http.NewRequestWithContext(ctx, method, c.cfg.Origin+path, payload)
	if e != nil {
		return e
	}
	q.Header.Set("Origin", c.cfg.Origin)
	q.Header.Set("Content-Type", "application/json")
	if c.csrf != "" {
		q.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, e := c.http.Do(q)
	if e != nil {
		return fmt.Errorf("%s %s: transport failure", method, path)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		return fmt.Errorf("%s %s: status %d, want %d", method, path, resp.StatusCode, want)
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(out) != nil {
		return fmt.Errorf("%s %s: undecodable response", method, path)
	}
	return nil
}

func (c *client) dial(ctx context.Context, path, protocol, ticket string) (*websocket.Conn, error) {
	short, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	w, _, e := websocket.Dial(short, "wss"+strings.TrimPrefix(c.cfg.Origin, "https")+path+"/attach",
		&websocket.DialOptions{HTTPClient: c.http, HTTPHeader: http.Header{"Origin": []string{c.cfg.Origin}}, Subprotocols: []string{protocol}})
	if e != nil {
		return nil, errors.New("attach failed")
	}
	if w.Subprotocol() != protocol {
		w.CloseNow()
		return nil, errors.New("attach negotiated another subprotocol")
	}
	b, _ := json.Marshal(map[string]string{"ticket": ticket})
	if e := w.Write(short, websocket.MessageText, b); e != nil {
		w.CloseNow()
		return nil, errors.New("ticket write failed")
	}
	return w, nil
}

func nonce() string {
	return fmt.Sprintf("m0-latency-%d", time.Now().UnixNano())
}

// ---- terminal ----

// A zero cursor is valid, so distinguish it from an absent offset.
type terminalReply struct {
	Version      int     `json:"version"`
	Session      string  `json:"session_id"`
	Epoch        string  `json:"agent_epoch"`
	Request      string  `json:"request_sha256"`
	WriterLease  string  `json:"writer_lease,omitempty"`
	Status       string  `json:"status"`
	NextSequence uint64  `json:"next_sequence,omitempty"`
	FirstOffset  *uint64 `json:"first_offset,omitempty"`
	NextOffset   *uint64 `json:"next_offset,omitempty"`
	Data         []byte  `json:"data,omitempty"`
}

type exchanger interface {
	exchange(ctx context.Context, frame map[string]any) (*terminalReply, error)
}

var terminalEpoch = regexp.MustCompile(`^[a-f0-9]{32}$`)
var requestDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

// The browser cannot reconstruct the private request. Check digest shape
// and bind every response to the shell established by the open frame.
func (r terminalReply) matches(session, epoch string) bool {
	return r.Version == 1 && r.Session == session && terminalEpoch.MatchString(r.Epoch) &&
		(epoch == "" || r.Epoch == epoch) && requestDigest.MatchString(r.Request) && r.WriterLease == ""
}

type wsExchanger struct {
	w              *websocket.Conn
	session, epoch string
}

func (x wsExchanger) exchange(ctx context.Context, frame map[string]any) (*terminalReply, error) {
	short, cancel := context.WithTimeout(ctx, sampleDeadline)
	defer cancel()
	b, _ := json.Marshal(frame)
	if e := x.w.Write(short, websocket.MessageText, b); e != nil {
		return nil, errors.New("terminal frame write failed")
	}
	kind, b, e := x.w.Read(short)
	if e != nil {
		return nil, errors.New("terminal frame read failed")
	}
	var r terminalReply
	if kind != websocket.MessageText || jsonv2.Unmarshal(b, &r) != nil || !r.matches(x.session, x.epoch) {
		return nil, errors.New("invalid terminal reply")
	}
	return &r, nil
}

func (c *client) terminal(ctx context.Context, r *Receipt) ([]Sample, error) {
	base := "/v1/projects/" + c.cfg.Project + "/machines/" + c.cfg.Machine + "/terminals"
	r.Stage = "create"
	var created struct {
		Terminal struct {
			ID string `json:"id"`
		} `json:"terminal"`
	}
	spec := map[string]int{"rows": 24, "cols": 80, "idle_timeout_ms": 120000, "max_lifetime_ms": int(terminalLifetime.Milliseconds())}
	if e := c.request(ctx, base, map[string]any{"key": nonce(), "open_spec": spec}, 202, &created); e != nil {
		return nil, e
	}
	if !safeID.MatchString(created.Terminal.ID) {
		return nil, errors.New("terminal id missing")
	}
	r.Session = created.Terminal.ID
	path := base + "/" + created.Terminal.ID
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	r.Stage = "ticket"
	if e := c.request(ctx, path+"/tickets", map[string]string{"mode": "control"}, 201, &ticket); e != nil {
		return nil, e
	}
	r.Stage = "attach"
	w, e := c.dial(ctx, path, TerminalProtocol, ticket.Ticket)
	if e != nil {
		return nil, e
	}
	defer w.CloseNow()
	short, cancel := context.WithTimeout(ctx, 10*time.Second)
	kind, b, e := w.Read(short)
	cancel()
	var opened terminalReply
	if e != nil || kind != websocket.MessageText || jsonv2.Unmarshal(b, &opened) != nil || !opened.matches(r.Session, "") {
		return nil, errors.New("terminal open frame missing")
	}
	if opened.Status != "running" {
		return nil, errors.New("terminal is not running")
	}
	if opened.NextSequence == 0 {
		return nil, errors.New("terminal open frame has no sequence")
	}
	r.Stage = "measure"
	t := &termSession{x: wsExchanger{w: w, session: r.Session, epoch: opened.Epoch}, seq: opened.NextSequence}
	samples, e := t.measure(ctx, *c.cfg.Warmup, c.cfg.Samples, time.Duration(c.cfg.IntervalMS)*time.Millisecond)
	if e != nil {
		return samples, e
	}
	r.Stage = "close"
	if res, e := t.x.exchange(ctx, map[string]any{"op": "close"}); e != nil || res.Status != "closed" {
		return samples, errors.New("terminal close unconfirmed")
	}
	return samples, nil
}

type termSession struct {
	x      exchanger
	seq    uint64
	cursor uint64
	now    func() time.Time
	sleep  func(time.Duration)
}

func (t *termSession) read(ctx context.Context) ([]byte, error) {
	const maxRead = 4096
	res, e := t.x.exchange(ctx, map[string]any{"op": "read", "cursor": t.cursor, "max_bytes": maxRead})
	if e != nil {
		return nil, e
	}
	if res.Status != "running" {
		return nil, errors.New("terminal stopped during measurement")
	}
	if res.FirstOffset == nil || *res.FirstOffset > t.cursor || res.NextOffset == nil ||
		*res.NextOffset < t.cursor || *res.NextOffset-t.cursor != uint64(len(res.Data)) || len(res.Data) > maxRead {
		return nil, errors.New("terminal read offsets do not match output")
	}
	t.cursor = *res.NextOffset
	return res.Data, nil
}

func (t *termSession) input(ctx context.Context, data []byte) error {
	res, e := t.x.exchange(ctx, map[string]any{"op": "input", "sequence": t.seq, "data": data})
	if e != nil {
		return e
	}
	if res.Status != "running" || res.NextSequence == 0 || res.NextSequence != t.seq+1 {
		return errors.New("terminal input not acknowledged")
	}
	t.seq++
	return nil
}

// drain reads until one read returns no data, bounded by sampleDeadline.
func (t *termSession) drain(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, sampleDeadline)
	defer cancel()
	deadline := t.now().Add(sampleDeadline)
	for t.now().Before(deadline) {
		data, e := t.read(ctx)
		if e != nil {
			return e
		}
		if len(data) == 0 && !t.now().After(deadline) {
			return ctx.Err()
		}
	}
	return errors.New("terminal output never went quiet")
}

// The input acknowledgement and all polls share one sample budget.
func (t *termSession) echo(ctx context.Context, s *Sample, ch byte) error {
	ctx, cancel := context.WithTimeout(ctx, sampleDeadline)
	defer cancel()
	t0 := t.now()
	if err := t.input(ctx, []byte{ch}); err != nil {
		return err
	}
	ack := t.now()
	s.AckNS = ack.Sub(t0).Nanoseconds()
	for {
		p0 := t.now()
		if p0.Sub(t0) >= sampleDeadline {
			break
		}
		data, err := t.read(ctx)
		if err != nil {
			return err
		}
		p1 := t.now()
		if p1.Sub(t0) > sampleDeadline {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		s.Polls++
		s.LastPollNS = p1.Sub(p0).Nanoseconds()
		if bytes.IndexByte(data, ch) >= 0 {
			s.LatencyNS = p1.Sub(t0).Nanoseconds()
			return nil
		}
	}
	return fmt.Errorf("sample %d: echo absent after %s (does the shell echo?)", s.Index, sampleDeadline)
}

func (t *termSession) measure(ctx context.Context, warmup, samples int, interval time.Duration) ([]Sample, error) {
	if t.now == nil {
		t.now = time.Now
	}
	if t.sleep == nil {
		t.sleep = time.Sleep
	}
	out := []Sample{}
	if e := t.drain(ctx); e != nil {
		return out, e
	}
	if e := t.input(ctx, []byte{0x15}); e != nil { // Ctrl-U clears the line
		return out, e
	}
	if e := t.drain(ctx); e != nil {
		return out, e
	}
	for i := 0; i < warmup+samples; i++ {
		if i > 0 && i%clearEvery == 0 {
			if e := t.input(ctx, []byte{0x15}); e != nil {
				return out, e
			}
			if e := t.drain(ctx); e != nil {
				return out, e
			}
		}
		s := Sample{Index: i, Warmup: i < warmup}
		if err := t.echo(ctx, &s, byte('a'+i%26)); err != nil {
			return out, err
		}
		out = append(out, s)
		t.sleep(interval)
		if e := t.drain(ctx); e != nil {
			return out, e
		}
	}
	if e := t.input(ctx, []byte{0x15}); e != nil {
		return out, e
	}
	return out, nil
}

// ---- desktop ----

func (c *client) desktop(ctx context.Context, r *Receipt) ([]Sample, error) {
	base := "/v1/projects/" + c.cfg.Project + "/machines/" + c.cfg.Machine + "/desktops"
	r.Stage = "create"
	var created struct {
		Desktop struct {
			ID string `json:"id"`
		} `json:"desktop"`
	}
	if e := c.request(ctx, base, map[string]any{"key": nonce(), "mode": "control"}, 202, &created); e != nil {
		return nil, e
	}
	if !safeID.MatchString(created.Desktop.ID) {
		return nil, errors.New("desktop id missing")
	}
	r.Session = created.Desktop.ID
	path := base + "/" + created.Desktop.ID
	// A desktop session outlives its socket and counts against the machine's
	// live-session limit until it expires, so revoke it on every exit path.
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		var out map[string]any
		ok := c.call(cleanup, http.MethodDelete, path, nil, 200, &out) == nil
		r.Revoked = &ok
	}()
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	r.Stage = "ticket"
	if e := c.request(ctx, path+"/tickets", map[string]any{}, 201, &ticket); e != nil {
		return nil, e
	}
	r.Stage = "attach"
	w, e := c.dial(ctx, path, DesktopProtocol, ticket.Ticket)
	if e != nil {
		return nil, e
	}
	defer w.CloseNow()
	// No client-side pacing: the gateway already paces, and pacing here would
	// add delay that is not part of the product path.
	conn := websocket.NetConn(ctx, w, websocket.MessageBinary)
	w.SetReadLimit(64 << 10)
	defer conn.Close()
	r.Stage = "rfb_handshake"
	d, e := handshake(conn)
	if e != nil {
		return nil, e
	}
	r.Display = map[string]any{"width": d.width, "height": d.height, "bits_per_pixel": d.bpp}
	r.Stage = "measure"
	samples, e := d.measure(ctx, *c.cfg.Warmup, c.cfg.Samples, time.Duration(c.cfg.IntervalMS)*time.Millisecond)
	r.Display["bytes_read"] = d.bytes.Load()
	r.Display["updates"] = d.updates
	return samples, e
}

type display struct {
	conn          net.Conn
	width, height int
	bpp           int
	events        chan update
	bytes         atomic.Int64
	updates       int
	updateBytes   int64
	now           func() time.Time
	sleep         func(time.Duration)
	quiet         time.Duration
}

type rect struct{ x, y, w, h int }

type update struct {
	size    int64
	started time.Time
	header  time.Time
	done    time.Time
	rects   []rect
	err     error
}

func readFull(c net.Conn, n int) ([]byte, error) {
	b := make([]byte, n)
	_, e := io.ReadFull(c, b)
	return b, e
}

// handshake performs the RFB 3.8 client side with None security, a shared
// ClientInit and Raw encoding only.
func handshake(c net.Conn) (*display, error) {
	c.SetDeadline(time.Now().Add(15 * time.Second))
	defer c.SetDeadline(time.Time{})
	v, e := readFull(c, 12)
	if e != nil || string(v) != "RFB 003.008\n" {
		return nil, errors.New("server is not RFB 3.8")
	}
	if _, e := c.Write([]byte("RFB 003.008\n")); e != nil {
		return nil, e
	}
	n, e := readFull(c, 1)
	if e != nil || n[0] == 0 {
		return nil, errors.New("server offered no security type")
	}
	types, e := readFull(c, int(n[0]))
	if e != nil || bytes.IndexByte(types, 1) < 0 {
		return nil, errors.New("server did not offer None security")
	}
	if _, e := c.Write([]byte{1}); e != nil {
		return nil, e
	}
	res, e := readFull(c, 4)
	if e != nil || binary.BigEndian.Uint32(res) != 0 {
		return nil, errors.New("security handshake failed")
	}
	if _, e := c.Write([]byte{1}); e != nil { // shared ClientInit
		return nil, e
	}
	si, e := readFull(c, 24)
	if e != nil {
		return nil, errors.New("ServerInit missing")
	}
	d := &display{conn: c, width: int(binary.BigEndian.Uint16(si[0:])), height: int(binary.BigEndian.Uint16(si[2:])), bpp: int(si[4])}
	if d.width < minDesktopWidth || d.height < 1 || d.width > maxDesktopWidth || d.height > maxDesktopHeight {
		return nil, errors.New("ServerInit geometry out of bounds")
	}
	if d.bpp != 8 && d.bpp != 16 && d.bpp != 32 {
		return nil, errors.New("ServerInit pixel format unsupported")
	}
	nameLen := binary.BigEndian.Uint32(si[20:])
	if nameLen > 256 {
		return nil, errors.New("ServerInit name too long")
	}
	if _, e := readFull(c, int(nameLen)); e != nil {
		return nil, errors.New("ServerInit name truncated")
	}
	if _, e := c.Write([]byte{2, 0, 0, 1, 0, 0, 0, 0}); e != nil { // SetEncodings: Raw
		return nil, e
	}
	return d, nil
}

func (d *display) request(incremental bool) error {
	m := []byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if incremental {
		m[1] = 1
	}
	binary.BigEndian.PutUint16(m[6:], uint16(d.width))
	binary.BigEndian.PutUint16(m[8:], uint16(d.height))
	_, e := d.conn.Write(m)
	return e
}

func (d *display) pointer(x, y int) error {
	m := []byte{5, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(m[2:], uint16(x))
	binary.BigEndian.PutUint16(m[4:], uint16(y))
	_, e := d.conn.Write(m)
	return e
}

// reader stamps each FramebufferUpdate at its type byte, complete header
// and last pixel byte. The type can arrive before a pointer event even if
// the rest of the header arrives afterward.
func (d *display) reader() {
	defer close(d.events)
	for {
		t, e := readFull(d.conn, 1)
		if e != nil {
			d.events <- update{err: e}
			return
		}
		switch t[0] {
		case 0:
			started := d.now()
			h, e := readFull(d.conn, 3)
			if e != nil {
				d.events <- update{err: e}
				return
			}
			u := update{started: started, header: d.now(), size: 4}
			n := int(binary.BigEndian.Uint16(h[1:]))
			for i := 0; i < n; i++ {
				rh, e := readFull(d.conn, 12)
				if e != nil {
					d.events <- update{err: e}
					return
				}
				r := rect{int(binary.BigEndian.Uint16(rh[0:])), int(binary.BigEndian.Uint16(rh[2:])), int(binary.BigEndian.Uint16(rh[4:])), int(binary.BigEndian.Uint16(rh[6:]))}
				if enc := int32(binary.BigEndian.Uint32(rh[8:])); enc != 0 {
					d.events <- update{err: fmt.Errorf("server sent encoding %d, not Raw", enc)}
					return
				}
				if r.x+r.w > d.width || r.y+r.h > d.height {
					d.events <- update{err: errors.New("rectangle outside the framebuffer")}
					return
				}
				size := int64(r.w) * int64(r.h) * int64(d.bpp/8)
				if _, e := io.CopyN(io.Discard, d.conn, size); e != nil {
					d.events <- update{err: e}
					return
				}
				d.bytes.Add(12 + size)
				u.size += 12 + size
				u.rects = append(u.rects, r)
			}
			d.bytes.Add(4)
			u.done = d.now()
			d.events <- u
		case 2: // Bell
			d.bytes.Add(1)
		case 3: // ServerCutText
			h, e := readFull(d.conn, 7)
			if e != nil {
				d.events <- update{err: e}
				return
			}
			n := binary.BigEndian.Uint32(h[3:])
			if n > 1<<20 {
				d.events <- update{err: errors.New("ServerCutText too long")}
				return
			}
			if _, e := io.CopyN(io.Discard, d.conn, int64(n)); e != nil {
				d.events <- update{err: e}
				return
			}
			d.bytes.Add(8 + int64(n))
		default:
			d.events <- update{err: fmt.Errorf("unsupported server message %d", t[0])}
			return
		}
	}
}

func near(r rect, x, y int) bool {
	return r.w > 0 && r.h > 0 && r.x <= x+pointerBox && x-pointerBox < r.x+r.w && r.y <= y+pointerBox && y-pointerBox < r.y+r.h
}

// hits reports whether an update that started arriving at or after t0 has a
// rectangle near (x, y). An update already arriving before the event cannot
// show it, whatever it covers.
func hits(u update, t0 time.Time, x, y int) bool {
	if u.started.Before(t0) || u.header.Before(u.started) {
		return false
	}
	for _, r := range u.rects {
		if near(r, x, y) {
			return true
		}
	}
	return false
}

func (d *display) next(ctx context.Context, wait time.Duration) (update, bool, error) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case u, ok := <-d.events:
		if !ok {
			return u, false, errors.New("desktop stream ended")
		}
		if u.err != nil {
			return u, false, errors.New("desktop stream failed: " + u.err.Error())
		}
		// Attribute only complete updates consumed here. The reader may
		// already be parsing the next message.
		d.updates++
		d.updateBytes += u.size
		return u, true, d.request(true)
	case <-timer.C:
		return update{}, false, nil
	case <-ctx.Done():
		return update{}, false, ctx.Err()
	}
}

// A context alone cannot interrupt a blocked net.Conn.Write.
func (d *display) boundWrites(ctx context.Context, budget time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(budget)
	if outer, ok := ctx.Deadline(); ok && outer.Before(deadline) {
		deadline = outer
	}
	return d.conn.SetWriteDeadline(deadline)
}

func (d *display) initialFrame(ctx context.Context, x, y int) error {
	if err := d.boundWrites(ctx, sampleDeadline); err != nil {
		return err
	}
	defer d.conn.SetWriteDeadline(time.Time{})
	if err := d.pointer(x, y); err != nil {
		return err
	}
	return d.request(false)
}

// settle consumes updates until none arrives for d.quiet. Exactly one
// incremental request stays outstanding after each update. During setup,
// a tiled or delayed first frame must cover the screen before quiet counts.
func (d *display) settle(ctx context.Context, initial bool) error {
	deadline := d.now().Add(30 * time.Second)
	var covered []bool
	if initial {
		// Handshake bounds the display to 1280 by 800. The reader checks
		// rectangle bounds and publishes only fully consumed pixel data.
		covered = make([]bool, d.width*d.height)
	}
	missing := len(covered)
	defer d.conn.SetWriteDeadline(time.Time{})
	for {
		left := deadline.Sub(d.now())
		if left < d.quiet {
			break
		}
		if err := d.boundWrites(ctx, min(left, sampleDeadline)); err != nil {
			return err
		}
		u, got, e := d.next(ctx, d.quiet)
		if e != nil {
			return e
		}
		if missing > 0 {
			for _, r := range u.rects {
				for y := r.y; y < r.y+r.h; y++ {
					start := y*d.width + r.x
					row := covered[start : start+r.w]
					for i, seen := range row {
						if !seen {
							row[i] = true
							missing--
						}
					}
				}
				if missing == 0 {
					break
				}
			}
			continue
		}
		if !got {
			if d.now().After(deadline) {
				break
			}
			return ctx.Err()
		}
	}
	if missing > 0 {
		return errors.New("incomplete initial desktop frame")
	}
	return errors.New("desktop never went quiet")
}

// A ready event can win the timer race in next. Require both the header
// and the complete pixel payload within the original sample window.
func (d *display) pointerSample(ctx context.Context, s *Sample, x, y int) error {
	if err := d.boundWrites(ctx, sampleDeadline); err != nil {
		return err
	}
	defer d.conn.SetWriteDeadline(time.Time{})
	t0 := d.now()
	if err := d.pointer(x, y); err != nil {
		return err
	}
	for {
		left := sampleDeadline - d.now().Sub(t0)
		if left <= 0 {
			break
		}
		u, got, err := d.next(ctx, left)
		if err != nil {
			return err
		}
		if !got || u.done.Sub(t0) > sampleDeadline {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		s.Updates++
		if hits(u, t0, x, y) {
			if u.done.Before(u.header) {
				return errors.New("desktop update finished before its header")
			}
			s.LatencyNS = u.header.Sub(t0).Nanoseconds()
			s.CompleteNS = u.done.Sub(t0).Nanoseconds()
			return nil
		}
	}
	return fmt.Errorf("sample %d: no update touched the pointer within %s", s.Index, sampleDeadline)
}

func (d *display) measure(ctx context.Context, warmup, samples int, interval time.Duration) ([]Sample, error) {
	if d.now == nil {
		d.now = time.Now
	}
	if d.sleep == nil {
		d.sleep = time.Sleep
	}
	if d.quiet == 0 {
		d.quiet = desktopQuiet
	}
	d.events = make(chan update, 64)
	go d.reader()
	out := []Sample{}
	cx, cy := d.width/2, d.height/2
	points := [2][2]int{{cx - pointerOffset, cy}, {cx + pointerOffset, cy}}
	if e := d.initialFrame(ctx, points[1][0], points[1][1]); e != nil {
		return out, e
	}
	if e := d.settle(ctx, true); e != nil {
		return out, e
	}
	for i := 0; i < warmup+samples; i++ {
		x, y := points[i%2][0], points[i%2][1]
		s := Sample{Index: i, Warmup: i < warmup}
		before, count, start := d.updateBytes, d.updates, d.now()
		if err := d.pointerSample(ctx, &s, x, y); err != nil {
			return out, err
		}
		out = append(out, s)
		d.sleep(interval)
		if e := d.settle(ctx, false); e != nil {
			return out, e
		}
		out[len(out)-1].Cycle = &rfbCycle{
			ElapsedNS: d.now().Sub(start).Nanoseconds(),
			Updates:   int64(d.updates - count),
			Bytes:     d.updateBytes - before,
		}
	}
	return out, nil
}
