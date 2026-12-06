// Lab-only stream close client for the M3 installed fault matrix
// (docs/runbooks/m3-installed-fault-matrix.md): T1 (an expired ticket is
// presented) and the G1 reader (the still-attached terminal across a
// guest-agent kill). It speaks the dashboard's browser routes exactly as the
// browser does (Origin, the session cookie, the subprotocol, the first ticket
// message and the terminal frames) through the operator's tunnel, and reports
// the typed close code and reason the browser would see
// (internal/httpapi/stream_close.go).
//
// Configuration is the environment only (see loadConfig). It refuses (exit 2,
// nothing sent) unless every value matches its form and LAB_CONFIRM is exactly
// --lab-confirm=<CASE>:<MACHINE>:<RUN>. It touches only the terminal or
// desktop session it creates itself, under idempotency keys bound to RUN, and
// refuses a replayed creation. The cookie, CSRF token and tickets stay in
// memory: no output, receipt or error text carries them, nor terminal bytes.
//
// Exit codes: 0 every check passed; 1 a check failed (the receipt or the last
// stdout line says which; a stop condition); 2 refused before any request.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/coder/websocket"
)

// closeContract is the typed close contract of #473
// (internal/httpapi/stream_close.go streamCloseReasons, in its order;
// docs/operator/stream-close-reasons.md). Retry is the dashboard rule:
// only attachment_busy is retried, once (desktop and terminal).
type closeContract struct {
	Code   int
	Reason string
	Retry  string
}

var contract = []closeContract{
	{4000, "session_ended", "none"},
	{4001, "idle_timeout", "none"},
	{4002, "invalid_message", "none"},
	{4003, "relay_ended", "none"},
	{4401, "unauthorized", "none"},
	{4403, "revoked", "none"},
	{4409, "attachment_busy", "once"},
	{4410, "ticket_expired", "none"},
	{4411, "ticket_used", "none"},
	{4412, "generation_mismatch", "none"},
	{4422, "session_unavailable", "none"},
	{4429, "capacity", "none"},
	{4500, "server_error", "none"},
	{4503, "node_unavailable", "none"},
	{4504, "node_timeout", "none"},
	{1001, "server_shutdown", "none"},
}

// closeObservation is what the client saw when a stream ended. Class is
// "typed" (a documented code with its documented reason), "mismatch" (a
// documented code or reason, but not the documented pair; the dashboard
// ignores it), "no_frame" (the transport ended without a close frame; a
// browser reports 1006), "untyped" (any other close frame, such as 1000 or
// 1009) or "none" (the stream did not end). Reason is recorded only when it is
// a documented token; any other non-empty reason is "unrecognized".
type closeObservation struct {
	Code   int    `json:"code"`
	Reason string `json:"reason"`
	Class  string `json:"class"`
	Retry  string `json:"dashboard_retry,omitempty"`
}

func lookup(reason string) (closeContract, bool) {
	for _, c := range contract {
		if c.Reason == reason {
			return c, true
		}
	}
	return closeContract{}, false
}

// classify parses a close code and reason into an observation.
func classify(code int, reason string) closeObservation {
	if code < 0 || code == 1006 {
		return closeObservation{Code: 1006, Reason: "", Class: "no_frame"}
	}
	o := closeObservation{Code: code, Class: "untyped"}
	byReason, known := lookup(reason)
	switch {
	case known:
		o.Reason = reason
	case reason != "":
		o.Reason = "unrecognized"
	}
	if known && byReason.Code == code {
		o.Class, o.Retry = "typed", byReason.Retry
		return o
	}
	for _, c := range contract {
		if c.Code == code {
			o.Class = "mismatch"
		}
	}
	if known {
		o.Class = "mismatch"
	}
	return o
}

// observeClose classifies the error that ended a read on a client socket.
func observeClose(e error) closeObservation {
	if e == nil {
		return closeObservation{Class: "none"}
	}
	var ce websocket.CloseError
	if errors.As(e, &ce) {
		return classify(int(ce.Code), ce.Reason)
	}
	return classify(-1, "")
}

// expect reports whether o is exactly the documented close for reason.
func expect(o closeObservation, reason string) bool {
	want, ok := lookup(reason)
	return ok && o.Class == "typed" && o.Code == want.Code && o.Reason == want.Reason
}

var (
	hex32     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	runForm   = regexp.MustCompile(`^lw2-20[0-9]{6}-[a-z0-9]{1,12}$`)
	ticketRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	errRefuse = errors.New("refused")
)

type config struct {
	Case, Run, Origin, CAFile, StateDir, Project, Machine, ReceiptDir string
	Generation                                                        int64
}

// loadConfig validates the environment. Every refusal names the variable,
// never its value.
func loadConfig(env func(string) string) (config, error) {
	c := config{Case: env("CASE"), Run: env("RUN"), Origin: env("ORIGIN"), CAFile: env("CA_FILE"), StateDir: env("STATE_DIR"), Project: env("PROJECT"), Machine: env("MACHINE"), ReceiptDir: env("RECEIPT_DIR")}
	bad := func(name, form string) (config, error) {
		return config{}, fmt.Errorf("%w: %s must be %s", errRefuse, name, form)
	}
	switch c.Case {
	case "T1-terminal", "T1-desktop", "G1":
	default:
		return bad("CASE", "T1-terminal, T1-desktop or G1")
	}
	if !runForm.MatchString(c.Run) {
		return bad("RUN", "lw2-<YYYYMMDD>-<1..12 [a-z0-9]>")
	}
	u, e := url.Parse(c.Origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.Port() == "" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || u.Host != u.Hostname()+":"+u.Port() && "["+u.Hostname()+"]:"+u.Port() != u.Host {
		return bad("ORIGIN", "https://<loopback IP literal>:<port> with no path")
	}
	if port, e := strconv.Atoi(u.Port()); e != nil || port < 1 || port > 65535 || strconv.Itoa(port) != u.Port() {
		return bad("ORIGIN", "https://<loopback IP literal>:<port> with no path")
	}
	for name, p := range map[string]string{"CA_FILE": c.CAFile, "STATE_DIR": c.StateDir, "RECEIPT_DIR": c.ReceiptDir} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\n\r") {
			return bad(name, "an absolute clean path")
		}
	}
	if !hex32.MatchString(c.Project) {
		return bad("PROJECT", "32 lowercase hex")
	}
	if !hex32.MatchString(c.Machine) {
		return bad("MACHINE", "32 lowercase hex")
	}
	g := env("GENERATION")
	n, e := strconv.ParseInt(g, 10, 64)
	if e != nil || n < 1 || strconv.FormatInt(n, 10) != g {
		return bad("GENERATION", "the machine generation, a positive decimal")
	}
	c.Generation = n
	if env("LAB_CONFIRM") != "--lab-confirm="+c.Case+":"+c.Machine+":"+c.Run {
		return bad("LAB_CONFIRM", "exactly --lab-confirm=<CASE>:<MACHINE>:<RUN>")
	}
	return c, nil
}

// protected reads a private regular file: an owner-only (0600) single-link
// file of this user, reached through no symlink and no group- or
// world-writable directory.
func protected(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errRefuse
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, e := os.Lstat(dir)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 {
			return nil, errRefuse
		}
		if dir == "/" {
			break
		}
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, errRefuse
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, errRefuse
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || raw.Uid != uint32(os.Geteuid()) || raw.Nlink != 1 || st.Size() > max {
		return nil, errRefuse
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, errRefuse
	}
	return b, nil
}

type session struct {
	Version   int       `json:"version"`
	Origin    string    `json:"origin"`
	UserID    string    `json:"user_id"`
	Cookie    string    `json:"cookie"`
	CSRF      string    `json:"csrf"`
	ExpiresAt time.Time `json:"expires_at"`
}

func loadSession(path, origin string, now time.Time) (session, error) {
	var s session
	b, e := protected(path, 16384)
	if e != nil {
		return s, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF || s.Version != 1 || s.Origin != origin || !hex32.MatchString(s.UserID) || s.Cookie == "" || s.CSRF == "" || !now.Add(10*time.Minute).Before(s.ExpiresAt) {
		return session{}, errRefuse
	}
	return s, nil
}

// failure carries a stage name only; it never wraps a server body or a value.
type failure struct{ Stage, Check string }

func (f failure) Error() string { return f.Stage + ": " + f.Check }
func fail(stage, check string) error {
	return failure{stage, check}
}

type client struct {
	cfg   config
	s     session
	http  *http.Client
	tls   *tls.Config
	stage string
}

func newClient(cfg config, s session, roots *x509.CertPool) *client {
	t := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return &client{cfg: cfg, s: s, tls: t, http: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: t, Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}}
}

type answer struct {
	Status int
	Date   time.Time
	Body   map[string]any
}

// call makes one authenticated dashboard API request. The response body is
// bounded and decoded strictly as one JSON object.
func (c *client) call(ctx context.Context, method, path string, body any) (answer, error) {
	var reader io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return answer{}, fail(c.stage, "request_encoding")
		}
		reader = bytes.NewReader(b)
	}
	r, e := http.NewRequestWithContext(ctx, method, c.cfg.Origin+path, reader)
	if e != nil {
		return answer{}, fail(c.stage, "request")
	}
	r.Header.Set("Origin", c.cfg.Origin)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		r.Header.Set("X-CSRF-Token", c.s.CSRF)
	}
	r.AddCookie(&http.Cookie{Name: "__Host-agents-cloud", Value: c.s.Cookie})
	resp, e := c.http.Do(r)
	if e != nil {
		return answer{}, fail(c.stage, "transport")
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if e != nil || len(raw) > 65536 {
		return answer{}, fail(c.stage, "response_bound")
	}
	a := answer{Status: resp.StatusCode}
	a.Date, _ = http.ParseTime(resp.Header.Get("Date"))
	if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &a.Body) != nil {
		return answer{}, fail(c.stage, "response_json")
	}
	return a, nil
}

func (c *client) checkSession(ctx context.Context) error {
	c.stage = "session"
	a, e := c.call(ctx, http.MethodGet, "/v1/session", nil)
	if e != nil {
		return e
	}
	user, _ := a.Body["user"].(map[string]any)
	if a.Status != 200 || user == nil || user["id"] != c.s.UserID || user["platform_admin"] != false {
		return fail(c.stage, "session_identity")
	}
	return nil
}

func (c *client) machineBase() string {
	return "/v1/projects/" + c.cfg.Project + "/machines/" + c.cfg.Machine
}

// socket dials a browser stream route exactly as the dashboard does.
func (c *client) socket(ctx context.Context, path, protocol string) (*websocket.Conn, error) {
	dial, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	header := http.Header{"Origin": []string{c.cfg.Origin}}
	header.Set("Cookie", (&http.Cookie{Name: "__Host-agents-cloud", Value: c.s.Cookie}).String())
	w, resp, e := websocket.Dial(dial, "wss"+strings.TrimPrefix(c.cfg.Origin, "https")+path, &websocket.DialOptions{HTTPClient: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: c.tls, Proxy: nil}}, HTTPHeader: header, Subprotocols: []string{protocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		return nil, fail(c.stage, "upgrade_refused_"+strconv.Itoa(status))
	}
	if w.Subprotocol() != protocol {
		w.CloseNow()
		return nil, fail(c.stage, "subprotocol")
	}
	w.SetReadLimit(32768)
	return w, nil
}

func writeJSON(ctx context.Context, w *websocket.Conn, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return w.Write(short, websocket.MessageText, b)
}

// readFrame reads one terminal result frame or the close that ends the
// stream. A frame is decoded only as the fields the reader checks.
type frame struct {
	Version      int    `json:"version"`
	SessionID    string `json:"session_id"`
	AgentEpoch   string `json:"agent_epoch"`
	Status       string `json:"status"`
	ErrorCode    string `json:"error_code"`
	WriterLease  string `json:"writer_lease"`
	NextSequence uint64 `json:"next_sequence"`
	NextOffset   uint64 `json:"next_offset"`
	Data         []byte `json:"data"`
	ExitCode     *int   `json:"exit_code"`
	Closed       bool   `json:"closed"`
}

func readFrame(ctx context.Context, w *websocket.Conn, wait time.Duration) (*frame, closeObservation, error) {
	short, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	kind, b, e := w.Read(short)
	if e != nil {
		if short.Err() != nil && ctx.Err() == nil {
			return nil, closeObservation{Class: "none"}, errors.New("no answer")
		}
		return nil, observeClose(e), nil
	}
	var f frame
	if kind != websocket.MessageText || json.Unmarshal(b, &f) != nil {
		return nil, closeObservation{Class: "none"}, errors.New("not a terminal frame")
	}
	return &f, closeObservation{Class: "none"}, nil
}

// presentTicket opens a stream, sends the ticket as the first message and
// returns the close the gateway sends. A frame instead of a close is a
// failure: the ticket was accepted.
func (c *client) presentTicket(ctx context.Context, path, protocol, ticket string) (closeObservation, error) {
	w, e := c.socket(ctx, path, protocol)
	if e != nil {
		return closeObservation{}, e
	}
	defer w.CloseNow()
	if writeJSON(ctx, w, map[string]string{"ticket": ticket}) != nil {
		return closeObservation{}, fail(c.stage, "ticket_send")
	}
	short, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, _, e = w.Read(short)
	if e == nil {
		return closeObservation{}, fail(c.stage, "ticket_accepted")
	}
	if short.Err() != nil {
		return closeObservation{}, fail(c.stage, "no_close_within_15s")
	}
	return observeClose(e), nil
}

// holdPast waits until the server's clock is past expires by margin. The
// server clock is the Date header of the issuing answer (one-second
// resolution, so one second more), never the local clock.
func holdPast(issued answer, expires time.Time, margin time.Duration, sleep func(time.Duration)) (time.Duration, error) {
	if issued.Date.IsZero() || expires.Before(issued.Date.Add(-time.Second)) {
		return 0, errors.New("ticket expiry precedes its issue")
	}
	d := expires.Sub(issued.Date) + time.Second + margin
	if d > 90*time.Second {
		return 0, errors.New("ticket lifetime exceeds the product bound")
	}
	sleep(d)
	return d, nil
}

func randomHex() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic("random source unavailable")
	}
	return hex.EncodeToString(b[:])
}

func parseTime(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok {
		return time.Time{}, false
	}
	t, e := time.Parse(time.RFC3339Nano, s)
	return t, e == nil
}

const (
	terminalProtocol = "agents-cloud-terminal-v1"
	desktopProtocol  = "agents-cloud-desktop-v1"
)

// createTerminal creates this run's own terminal under key and refuses a
// replay (another run's or an earlier attempt's terminal is never adopted).
func (c *client) createTerminal(ctx context.Context, key string, idle, lifetime int) (map[string]any, error) {
	a, e := c.call(ctx, http.MethodPost, c.machineBase()+"/terminals", map[string]any{"key": key, "open_spec": map[string]int{"rows": 24, "cols": 80, "idle_timeout_ms": idle, "max_lifetime_ms": lifetime}})
	if e != nil {
		return nil, e
	}
	t, _ := a.Body["terminal"].(map[string]any)
	if a.Status != 202 || t == nil {
		return nil, fail(c.stage, "terminal_create_"+strconv.Itoa(a.Status))
	}
	if a.Body["replayed"] != false {
		return nil, fail(c.stage, "terminal_create_replayed")
	}
	id, _ := t["id"].(string)
	if !hex32.MatchString(id) || t["project_id"] != c.cfg.Project || t["machine_id"] != c.cfg.Machine || t["machine_generation"] != float64(c.cfg.Generation) {
		return nil, fail(c.stage, "terminal_binding")
	}
	return t, nil
}

func (c *client) terminalTicket(ctx context.Context, id string) (string, answer, time.Time, error) {
	a, e := c.call(ctx, http.MethodPost, c.machineBase()+"/terminals/"+id+"/tickets", map[string]string{"mode": "control"})
	if e != nil {
		return "", a, time.Time{}, e
	}
	ticket, _ := a.Body["ticket"].(string)
	expires, ok := parseTime(a.Body["expires_at"])
	if a.Status != 201 || !ticketRe.MatchString(ticket) || !ok {
		return "", a, time.Time{}, fail(c.stage, "ticket_issue_"+strconv.Itoa(a.Status))
	}
	return ticket, a, expires, nil
}

// openTerminal attaches with a fresh ticket and reads the open result.
func (c *client) openTerminal(ctx context.Context, id string) (*websocket.Conn, *frame, error) {
	ticket, _, _, e := c.terminalTicket(ctx, id)
	if e != nil {
		return nil, nil, e
	}
	w, e := c.socket(ctx, c.machineBase()+"/terminals/"+id+"/attach", terminalProtocol)
	if e != nil {
		return nil, nil, e
	}
	if writeJSON(ctx, w, map[string]string{"ticket": ticket}) != nil {
		w.CloseNow()
		return nil, nil, fail(c.stage, "ticket_send")
	}
	f, o, e := readFrame(ctx, w, 15*time.Second)
	if e != nil || f == nil {
		w.CloseNow()
		return nil, nil, fail(c.stage, "open_"+o.Reason)
	}
	if f.Version != 1 || f.SessionID != id || !hex32.MatchString(f.AgentEpoch) || f.Status != "running" || f.NextSequence < 1 || f.WriterLease != "" {
		w.CloseNow()
		return nil, nil, fail(c.stage, "open_result")
	}
	return w, f, nil
}

// prove types command (which must print marker through octal escapes, so the
// typed text never contains it) and reads until marker appears.
func prove(ctx context.Context, w *websocket.Conn, command, marker string, sequence uint64, cursor *uint64) (uint64, error) {
	if writeJSON(ctx, w, map[string]any{"op": "input", "sequence": sequence, "data": []byte(command)}) != nil {
		return 0, errors.New("input send")
	}
	f, _, e := readFrame(ctx, w, 15*time.Second)
	if e != nil || f == nil || f.Status != "running" || f.NextSequence != sequence+1 {
		return 0, errors.New("input unconfirmed")
	}
	var output []byte
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		if writeJSON(ctx, w, map[string]any{"op": "read", "cursor": *cursor, "max_bytes": 4096}) != nil {
			return 0, errors.New("read send")
		}
		r, _, e := readFrame(ctx, w, 15*time.Second)
		if e != nil || r == nil || r.Status != "running" || r.NextOffset < *cursor {
			return 0, errors.New("read failed")
		}
		*cursor = r.NextOffset
		output = append(output, r.Data...)
		if len(output) > 65536 {
			return 0, errors.New("output bound")
		}
		if bytes.Contains(bytes.ReplaceAll(output, []byte("\r\n"), []byte("\n")), []byte(marker)) {
			return sequence + 1, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return 0, errors.New("marker absent")
}

// closeShell ends a running shell explicitly and returns the stream's close.
func closeShell(ctx context.Context, w *websocket.Conn) (bool, closeObservation) {
	if writeJSON(ctx, w, map[string]string{"op": "close"}) != nil {
		return false, closeObservation{Class: "none"}
	}
	f, _, e := readFrame(ctx, w, 15*time.Second)
	closed := e == nil && f != nil && f.Status == "closed" && f.Closed
	_, o, _ := readFrame(ctx, w, 10*time.Second)
	return closed, o
}

// writeReceipt writes the receipt once (O_EXCL, 0600) into RECEIPT_DIR, an
// existing owner-only directory of this user.
func writeReceipt(dir, name string, v any) error {
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return errRefuse
	}
	if raw, ok := st.Sys().(*syscall.Stat_t); !ok || raw.Uid != uint32(os.Geteuid()) {
		return errRefuse
	}
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(append(b, '\n'))
	if e == nil {
		e = f.Sync()
	}
	return errors.Join(e, f.Close())
}

func receiptName(cfg config) string {
	return strings.ToLower(cfg.Case) + "-" + cfg.Run + ".json"
}

// t1 holds one issued ticket past its expires_at and presents it twice.
func (c *client) t1(ctx context.Context, sleep func(time.Duration)) (map[string]any, error) {
	r := map[string]any{"case": c.cfg.Case, "run": c.cfg.Run, "project_id": c.cfg.Project, "machine_id": c.cfg.Machine, "generation": c.cfg.Generation, "expected": map[string]any{"code": 4410, "reason": "ticket_expired"}, "passed": false}
	var path, protocol, ticket string
	var issued answer
	var expires time.Time
	var cleanup func() error
	c.stage = "create"
	if c.cfg.Case == "T1-terminal" {
		t, e := c.createTerminal(ctx, c.cfg.Run+"-t1-terminal", 60000, 600000)
		if e != nil {
			return r, e
		}
		id := t["id"].(string)
		r["terminal_id"] = id
		c.stage = "ticket"
		ticket, issued, expires, e = c.terminalTicket(ctx, id)
		if e != nil {
			return r, e
		}
		path, protocol = c.machineBase()+"/terminals/"+id+"/attach", terminalProtocol
		cleanup = func() error {
			c.stage = "cleanup"
			w, _, e := c.openTerminal(ctx, id)
			if e != nil {
				return e
			}
			defer w.CloseNow()
			closed, o := closeShell(ctx, w)
			r["cleanup"] = map[string]any{"fresh_ticket_attached": true, "shell_closed": closed, "close": o}
			if !closed || !expect(o, "session_ended") {
				return fail(c.stage, "explicit_close")
			}
			return nil
		}
	} else {
		a, e := c.call(ctx, http.MethodPost, c.machineBase()+"/desktops", map[string]string{"key": c.cfg.Run + "-t1-desktop", "mode": "control"})
		if e != nil {
			return r, e
		}
		d, _ := a.Body["desktop"].(map[string]any)
		id, _ := d["id"].(string)
		if a.Status != 202 || a.Body["replayed"] != false || !hex32.MatchString(id) {
			return r, fail(c.stage, "desktop_create_"+strconv.Itoa(a.Status))
		}
		r["desktop_id"] = id
		// The session's discovery carries the machine runtime it was created
		// for (guestdesktop.Runtime): the same binding as a terminal's.
		discovery, _ := d["discovery"].(map[string]any)
		bound := discovery != nil && discovery["project_id"] == c.cfg.Project && discovery["machine_id"] == c.cfg.Machine && discovery["machine_generation"] == float64(c.cfg.Generation)
		cleanup = func() error {
			c.stage = "cleanup"
			a, e := c.call(ctx, http.MethodDelete, c.machineBase()+"/desktops/"+id, nil)
			if e != nil {
				return e
			}
			revoked := a.Status == 200
			r["cleanup"] = map[string]any{"desktop_revoked": revoked}
			if !revoked {
				return fail(c.stage, "desktop_revoke_"+strconv.Itoa(a.Status))
			}
			return nil
		}
		if !bound {
			return r, errors.Join(fail(c.stage, "desktop_binding"), cleanup())
		}
		c.stage = "ticket"
		// The first desktop ticket binds the session (discovery). The
		// dashboard repeats only a 503 relay answer, at most twice.
		for attempt := 0; ; attempt++ {
			a, e = c.call(ctx, http.MethodPost, c.machineBase()+"/desktops/"+id+"/tickets", map[string]any{})
			if e != nil {
				return r, errors.Join(e, cleanup())
			}
			if a.Status == 503 && attempt < 2 {
				sleep(2 * time.Second)
				continue
			}
			break
		}
		ticket, _ = a.Body["ticket"].(string)
		var ok bool
		expires, ok = parseTime(a.Body["expires_at"])
		if a.Status != 201 || !ticketRe.MatchString(ticket) || !ok {
			return r, errors.Join(fail(c.stage, "ticket_issue_"+strconv.Itoa(a.Status)), cleanup())
		}
		issued = a
		path, protocol = c.machineBase()+"/desktops/"+id+"/attach", desktopProtocol
	}
	c.stage = "hold"
	held, e := holdPast(issued, expires, holdMargin, sleep)
	if e != nil {
		return r, errors.Join(fail(c.stage, "ticket_lifetime"), cleanup())
	}
	r["ticket"] = map[string]any{"issued_server_time": issued.Date.UTC().Format(time.RFC3339), "expires_at": expires.UTC().Format(time.RFC3339Nano), "held_ms": held.Milliseconds(), "other_tickets_issued_during_hold": 0}
	c.stage = "present_expired"
	first, e := c.presentTicket(ctx, path, protocol, ticket)
	if e != nil {
		return r, errors.Join(e, cleanup())
	}
	c.stage = "present_again"
	second, e := c.presentTicket(ctx, path, protocol, ticket)
	ticket = ""
	if e != nil {
		return r, errors.Join(e, cleanup())
	}
	r["first_presentation"], r["second_presentation"] = first, second
	// A consumed ticket answers 4411 ticket_used; 4410 again shows the expired
	// ticket was not consumed by the first presentation.
	r["ticket_not_consumed"] = expect(second, "ticket_expired")
	if e = cleanup(); e != nil {
		return r, e
	}
	if !expect(first, "ticket_expired") {
		return r, fail("present_expired", "close_differs")
	}
	if !expect(second, "ticket_expired") {
		return r, fail("present_again", "close_differs")
	}
	r["passed"] = true
	return r, nil
}

// lines is the G1 control channel from m3_fm_g1_kill.py: one word per line.
type lines struct {
	ch  chan string
	err chan error
}

func readLines(in io.Reader) lines {
	l := lines{ch: make(chan string, 4), err: make(chan error, 1)}
	go func() {
		s := bufio.NewScanner(io.LimitReader(in, 4096))
		s.Buffer(make([]byte, 64), 64)
		for s.Scan() {
			l.ch <- s.Text()
		}
		l.err <- errors.New("control channel closed")
	}()
	return l
}

func emit(out io.Writer, v any) {
	b, e := json.Marshal(v)
	if e == nil {
		out.Write(append(b, '\n'))
	}
}

// G1 timing: the hold polls a read every pollEvery (under the gateway's 60 s
// frame idle bound). On "quiet" it reads once more, then sends nothing for at
// most quietMax, so no frame is in flight while the agent dies and the idle
// bound (60 s from that last read) cannot end the socket first.
var (
	holdMargin = 5 * time.Second
	pollEvery  = 10 * time.Second
	quietMax   = 50 * time.Second
	armedMax   = 4 * time.Minute
	readerWait = 15 * time.Second
)

// g1 holds the old terminal attached across the guest-agent kill, then reads
// what the still-attached socket and a reattach receive (BRW-14).
func (c *client) g1(ctx context.Context, control lines, out io.Writer) (map[string]any, error) {
	r := map[string]any{"case": "G1", "run": c.cfg.Run, "passed": false}
	c.stage = "old_create"
	t, e := c.createTerminal(ctx, c.cfg.Run+"-g1-old", 900000, 3600000)
	if e != nil {
		return r, e
	}
	oldID := t["id"].(string)
	c.stage = "old_attach"
	w, opened, e := c.openTerminal(ctx, oldID)
	if e != nil {
		return r, e
	}
	defer func() { w.CloseNow() }()
	oldEpoch, sequence, cursor := opened.AgentEpoch, opened.NextSequence, uint64(0)
	probe := "/data/guest-crash-" + randomHex() + ".pid"
	c.stage = "probe"
	sequence, e = prove(ctx, w, "stty -echo; test ! -e "+probe+" && printf '%s\\n' $$ > "+probe+" && printf '\\107\\061\\137\\122\\105\\101\\104\\131\\012'\n", "G1_READY\n", sequence, &cursor)
	if e != nil {
		return r, fail(c.stage, e.Error())
	}
	r["old"] = map[string]any{"terminal_id": oldID, "agent_epoch": oldEpoch}
	emit(out, map[string]any{"stage": "armed", "terminal_id": oldID, "agent_epoch": oldEpoch, "probe_path": probe, "generation": c.cfg.Generation})
	c.stage = "hold"
	ticker := time.NewTicker(pollEvery)
	defer ticker.Stop()
	armed := time.After(armedMax)
	quiet := false
	var quietUntil <-chan time.Time
	keepalive := func() error {
		if writeJSON(ctx, w, map[string]any{"op": "read", "cursor": cursor, "max_bytes": 4096}) != nil {
			return fail(c.stage, "keepalive_send")
		}
		f, o, e := readFrame(ctx, w, readerWait)
		if e != nil || f == nil || f.Status != "running" || f.NextOffset < cursor {
			r["hold_close"] = o
			return fail(c.stage, "keepalive_read")
		}
		cursor = f.NextOffset
		return nil
	}
	for killed := false; !killed; {
		select {
		case <-armed:
			return r, fail(c.stage, "no_kill_signal")
		case <-quietUntil:
			return r, fail(c.stage, "quiet_window_exceeded")
		case e := <-control.err:
			return r, fail(c.stage, e.Error())
		case <-ticker.C:
			if quiet {
				continue
			}
			if e := keepalive(); e != nil {
				return r, e
			}
		case line := <-control.ch:
			switch {
			case line == "quiet" && !quiet:
				if e := keepalive(); e != nil {
					return r, e
				}
				quiet = true
				quietUntil = time.After(quietMax)
				emit(out, map[string]any{"stage": "quiet", "quiet_ms": quietMax.Milliseconds()})
			case line == "killed" && quiet:
				killed = true
			default:
				return r, fail(c.stage, "unexpected_control")
			}
		}
	}
	c.stage = "still_attached"
	frames := []map[string]any{
		{"op": "input", "sequence": sequence, "data": []byte("echo G1_ADOPTED\r")},
		{"op": "read", "cursor": cursor, "max_bytes": 1024},
		{"op": "resize", "sequence": sequence, "rows": 40, "cols": 120},
	}
	stale := []map[string]any{}
	allStale := true
	for _, q := range frames {
		row := map[string]any{"op": q["op"]}
		if writeJSON(ctx, w, q) != nil {
			row["sent"] = false
			allStale = false
			stale = append(stale, row)
			break
		}
		f, o, e := readFrame(ctx, w, readerWait)
		if e != nil || f == nil {
			row["close"] = o
			allStale = false
			stale = append(stale, row)
			break
		}
		ok := f.Status == "rejected" && f.ErrorCode == "stale_epoch" && f.SessionID == oldID && f.AgentEpoch == oldEpoch && f.WriterLease == "" && len(f.Data) == 0 && f.ExitCode == nil
		row["status"], row["error_code"], row["old_session"], row["old_epoch"], row["no_lease"], row["bytes"], row["stale_epoch"] = f.Status, f.ErrorCode, f.SessionID == oldID, f.AgentEpoch == oldEpoch, f.WriterLease == "", len(f.Data), ok
		allStale = allStale && ok
		stale = append(stale, row)
	}
	r["still_attached"] = stale
	w.Close(websocket.StatusNormalClosure, "")
	c.stage = "reattach"
	// The gateway releases the old attachment after its close; a ticket
	// request is safe to repeat, so retry it briefly.
	var ticket string
	statuses := []int{}
	for deadline := time.Now().Add(10 * time.Second); ticket == "" && time.Now().Before(deadline); {
		tk, a, _, e := c.terminalTicket(ctx, oldID)
		statuses = append(statuses, a.Status)
		if e == nil {
			ticket = tk
			break
		}
		time.Sleep(time.Second)
	}
	r["reattach_ticket_statuses"] = statuses
	var reattach closeObservation
	if ticket != "" {
		reattach, e = c.presentTicket(ctx, c.machineBase()+"/terminals/"+oldID+"/attach", terminalProtocol, ticket)
		ticket = ""
		if e != nil {
			r["reattach_error"] = e.Error()
		}
	}
	r["reattach_close"] = reattach
	c.stage = "new_terminal"
	nt, e := c.createTerminal(ctx, c.cfg.Run+"-g1-new", 60000, 600000)
	newOK := false
	if e == nil {
		newID := nt["id"].(string)
		nw, nopen, e := c.openTerminal(ctx, newID)
		if e == nil {
			ncursor := uint64(0)
			_, perr := prove(ctx, nw, "stty -echo; printf '\\107\\061\\137\\116\\105\\127\\012'\n", "G1_NEW\n", nopen.NextSequence, &ncursor)
			closed, o := closeShell(ctx, nw)
			nw.CloseNow()
			newOK = newID != oldID && nopen.AgentEpoch != oldEpoch && perr == nil && closed && expect(o, "session_ended")
			r["new"] = map[string]any{"terminal_id": newID, "new_epoch": nopen.AgentEpoch != oldEpoch, "shell_works": perr == nil, "shell_closed": closed, "close": o}
		} else {
			r["new_error"] = e.Error()
		}
	} else {
		r["new_error"] = e.Error()
	}
	switch {
	case !allStale:
		return r, fail("still_attached", "not_stale_epoch")
	case !expect(reattach, "session_unavailable"):
		return r, fail("reattach", "close_differs")
	case !newOK:
		return r, fail("new_terminal", "explicit_new_terminal")
	}
	r["passed"] = true
	return r, nil
}

func run(env func(string) string, stdin io.Reader, stdout io.Writer) int {
	cfg, e := loadConfig(env)
	if e != nil {
		fmt.Fprintln(stdout, "refused: "+strings.TrimPrefix(e.Error(), "refused: "))
		return 2
	}
	if cfg.Case != "G1" {
		if _, e := os.Lstat(filepath.Join(cfg.ReceiptDir, receiptName(cfg))); !errors.Is(e, os.ErrNotExist) {
			fmt.Fprintln(stdout, "refused: a receipt for this CASE and RUN exists")
			return 2
		}
	}
	pem, e := protected(cfg.CAFile, 65536)
	roots := x509.NewCertPool()
	if e != nil || !roots.AppendCertsFromPEM(pem) {
		fmt.Fprintln(stdout, "refused: CA_FILE must be a private PEM file")
		return 2
	}
	s, e := loadSession(filepath.Join(cfg.StateDir, "session.json"), cfg.Origin, time.Now())
	if e != nil {
		fmt.Fprintln(stdout, "refused: STATE_DIR must hold a current private CLI session for ORIGIN")
		return 2
	}
	c := newClient(cfg, s, roots)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if e = c.checkSession(ctx); e != nil {
		emit(stdout, map[string]any{"stage": "failed", "error": e.Error()})
		return 1
	}
	var r map[string]any
	if cfg.Case == "G1" {
		r, e = c.g1(ctx, readLines(stdin), stdout)
	} else {
		r, e = c.t1(ctx, time.Sleep)
	}
	if e != nil {
		r["error"] = e.Error()
	}
	r["finished_at"] = time.Now().UTC().Format(time.RFC3339)
	if cfg.Case != "G1" {
		if we := writeReceipt(cfg.ReceiptDir, receiptName(cfg), r); we != nil {
			r["receipt_written"] = false
			e = errors.Join(e, we)
		}
	}
	r["stage"] = "observed"
	emit(stdout, r)
	if e != nil || r["passed"] != true {
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Getenv, os.Stdin, os.Stdout))
}
