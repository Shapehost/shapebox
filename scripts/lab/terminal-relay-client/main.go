// Disposable lab-only client. Credentials and terminal bytes remain in memory.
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
	"github.com/coder/websocket"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"time"
)

type config struct {
	Origin, CA, Password, Project, Machine, Email string
	GatewayCrash                                  bool
	NodeCrash                                     bool
	GuestCrash                                    bool
}
type client struct {
	cfg  config
	http *http.Client
	csrf string
	ctx  context.Context
}

var fixtureStage = "configuration"

func must(e error) {
	if e != nil {
		panic("terminal fixture assertion failed")
	}
}
func (c *client) request(path string, body any, want int) map[string]any {
	var reader io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		must(e)
		reader = bytes.NewReader(b)
	}
	method := "GET"
	if body != nil {
		method = "POST"
	}
	r, e := http.NewRequestWithContext(c.ctx, method, c.cfg.Origin+path, reader)
	must(e)
	r.Header.Set("Origin", c.cfg.Origin)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", c.csrf)
	resp, e := c.http.Do(r)
	must(e)
	defer resp.Body.Close()
	if resp.StatusCode != want {
		panic("unexpected HTTP status")
	}
	var out map[string]any
	must(json.NewDecoder(io.LimitReader(resp.Body, 65537)).Decode(&out))
	return out
}
func login(cfg config, ctx context.Context) *client {
	if cfg.Email == "" {
		cfg.Email = "node-lab@example.test"
	}
	pem, e := os.ReadFile(cfg.CA)
	must(e)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		panic("invalid CA")
	}
	jar, _ := cookiejar.New(nil)
	c := &client{cfg: cfg, ctx: ctx, http: &http.Client{Timeout: 10 * time.Second, Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}}
	r := c.request("/v1/login", map[string]string{"email": cfg.Email, "password": cfg.Password}, 200)
	c.csrf = r["csrf"].(string)
	return c
}
func (c *client) attach(path, ticket string) *websocket.Conn {
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	w, _, e := websocket.Dial(ctx, "wss"+strings.TrimPrefix(c.cfg.Origin, "https")+path+"/attach", &websocket.DialOptions{HTTPClient: c.http, HTTPHeader: http.Header{"Origin": []string{c.cfg.Origin}}, Subprotocols: []string{"agents-cloud-terminal-v1"}})
	must(e)
	w.SetReadLimit(32768)
	send(ctx, w, map[string]string{"ticket": ticket})
	return w
}
func send(ctx context.Context, w *websocket.Conn, v any) {
	b, e := json.Marshal(v)
	must(e)
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	must(w.Write(short, websocket.MessageText, b))
}
func read(ctx context.Context, w *websocket.Conn) map[string]any {
	short, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, b, e := w.Read(short)
	must(e)
	var r map[string]any
	must(json.Unmarshal(b, &r))
	if _, ok := r["writer_lease"]; ok {
		panic("private lease exposed")
	}
	return r
}
func main() {
	defer func() {
		if recover() != nil {
			json.NewEncoder(os.Stdout).Encode(map[string]any{"stage": fixtureStage, "completed": false, "error": "assertion_failed"})
			os.Exit(1)
		}
	}()
	scan := bufio.NewScanner(os.Stdin)
	scan.Buffer(make([]byte, 4096), 16384)
	if !scan.Scan() {
		panic("missing configuration")
	}
	var cfg config
	must(json.Unmarshal(scan.Bytes(), &cfg))
	mode, modeErr := crashMode(cfg)
	must(modeErr)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	fixtureStage = "login"
	c := login(cfg, ctx)
	if mode == "guest" {
		guestCrash(ctx, c, scan)
		return
	}
	if mode != "" {
		relayCrash(ctx, c, scan, mode)
		return
	}
	fixtureStage = "create"
	base := "/v1/projects/" + cfg.Project + "/machines/" + cfg.Machine + "/terminals"
	created := c.request(base, map[string]any{"key": "lab-terminal-relay", "open_spec": map[string]int{"rows": 24, "cols": 80, "idle_timeout_ms": 60000, "max_lifetime_ms": 600000}}, 202)
	id := created["terminal"].(map[string]any)["id"].(string)
	path := base + "/" + id
	ticket := func() string {
		return c.request(path+"/tickets", map[string]string{"mode": "control"}, 201)["ticket"].(string)
	}
	fixtureStage = "negative_ownership"
	other := login(cfg, ctx)
	other.request(path+"/tickets", map[string]string{"mode": "control"}, 403)
	viewerConfig := cfg
	viewerConfig.Email = "terminal-viewer@example.test"
	viewer := login(viewerConfig, ctx)
	viewer.request(path+"/tickets", map[string]string{"mode": "control"}, 403)
	second := c.request(base, map[string]any{"key": "lab-terminal-other", "open_spec": map[string]int{"rows": 24, "cols": 80, "idle_timeout_ms": 60000, "max_lifetime_ms": 600000}}, 202)
	secondPath := base + "/" + second["terminal"].(map[string]any)["id"].(string)
	token := ticket()
	wrong := c.attach(secondPath, token)
	shortWrong, stopWrong := context.WithTimeout(ctx, 3*time.Second)
	_, _, wrongErr := wrong.Read(shortWrong)
	stopWrong()
	wrong.CloseNow()
	if wrongErr == nil {
		panic("wrong path accepted")
	}
	fixtureStage = "attach"
	w := c.attach(path, token)
	defer w.CloseNow()
	opened := read(ctx, w)
	seq := uint64(opened["next_sequence"].(float64))
	cursor := uint64(0)
	exchange := func(v any) map[string]any { send(ctx, w, v); return read(ctx, w) }
	input := func(text string, retry bool) {
		v := map[string]any{"op": "input", "sequence": seq, "data": []byte(text)}
		exchange(v)
		if retry {
			exchange(v)
		}
		seq++
	}
	await := func(marker string) {
		deadline := time.Now().Add(15 * time.Second)
		var output []byte
		for time.Now().Before(deadline) {
			r := exchange(map[string]any{"op": "read", "cursor": cursor, "max_bytes": 4096})
			cursor = uint64(r["next_offset"].(float64))
			if encoded, ok := r["data"].(string); ok {
				var data []byte
				b, _ := json.Marshal(encoded)
				must(json.Unmarshal(b, &data))
				output = append(output, data...)
			}
			if bytes.Contains(bytes.ReplaceAll(output, []byte("\r\n"), []byte("\n")), []byte(marker)) {
				return
			}
			if len(output) > 65536 {
				panic("output bound")
			}
			time.Sleep(50 * time.Millisecond)
		}
		panic("terminal marker absent")
	}
	// Construct markers from shell escapes so terminal echo cannot satisfy them.
	fixtureStage = "shell_setup"
	input("stty -echo; cd /data; export RELAY_TEST=preserved; printf '\\122\\105\\101\\104\\131\\012'\n", false)
	await("READY\n")
	fixtureStage = "sequence_resize"
	input("printf x >> relay-sequence-proof\n", true)
	exchange(map[string]any{"op": "resize", "sequence": seq, "rows": 37, "cols": 101})
	seq++
	input("test \"$(wc -c < relay-sequence-proof)\" = 1 && test \"$(stty size)\" = '37 101' && printf '\\117\\116\\103\\105\\012'\n", false)
	await("ONCE\n")
	fixtureStage = "reconnect"
	w.CloseNow()
	time.Sleep(250 * time.Millisecond)
	w = c.attach(path, ticket())
	opened = read(ctx, w)
	seq = uint64(opened["next_sequence"].(float64))
	input("test \"$PWD\" = /data && test \"$RELAY_TEST\" = preserved && printf '\\123\\101\\115\\105\\012'\n", false)
	await("SAME\n")
	fixtureStage = "ticket_replay"
	replay := c.attach(path, token)
	short, stop := context.WithTimeout(ctx, 3*time.Second)
	_, _, e := replay.Read(short)
	stop()
	replay.CloseNow()
	if e == nil {
		panic("ticket replay accepted")
	}
	fixtureStage = "close"
	exchange(map[string]any{"op": "close"})
	w.CloseNow()
	fmt.Println(`{"stage":"before_restart","completed":true,"same_shell":true,"sequence_retry_once":true,"resize":true,"ticket_replay_denied":true,"lease_redacted":true,"other_login_denied":true,"viewer_denied":true,"wrong_path_denied":true}`)
	fixtureStage = "awaiting_restart"
	if !scan.Scan() || scan.Text() != "restart-complete" {
		panic("missing restart signal")
	}
	// Original authenticated session retained only in memory; stale incarnation
	// denial is therefore independent of login ownership rejection.
	fixtureStage = "cold_incarnation"
	r, e := http.NewRequestWithContext(ctx, "GET", cfg.Origin+path, nil)
	must(e)
	r.Header.Set("Origin", cfg.Origin)
	resp, e := c.http.Do(r)
	must(e)
	defer resp.Body.Close()
	if resp.StatusCode != 409 {
		must(errors.New("old incarnation accepted"))
	}
	fmt.Println(`{"stage":"after_restart","completed":true,"old_incarnation_denied":true}`)
}

func waitSignal(ctx context.Context, scan *bufio.Scanner, want string) {
	done := make(chan bool, 1)
	go func() { done <- scan.Scan() && scan.Text() == want }()
	select {
	case ok := <-done:
		if !ok {
			panic("unexpected fixture signal")
		}
	case <-ctx.Done():
		panic("fixture signal timeout")
	}
}
func relayCrash(ctx context.Context, c *client, scan *bufio.Scanner, mode string) {
	fixtureStage = mode + "_create"
	base := "/v1/projects/" + c.cfg.Project + "/machines/" + c.cfg.Machine + "/terminals"
	var random [16]byte
	_, e := rand.Read(random[:])
	must(e)
	nonce := hex.EncodeToString(random[:])
	marker := mode + "-crash-" + nonce
	created := c.request(base, map[string]any{"key": nonce, "open_spec": map[string]int{"rows": 24, "cols": 80, "idle_timeout_ms": 600000, "max_lifetime_ms": 900000}}, 202)
	id := created["terminal"].(map[string]any)["id"].(string)
	path := base + "/" + id
	ticket := func() string {
		return c.request(path+"/tickets", map[string]string{"mode": "control"}, 201)["ticket"].(string)
	}
	w := c.attach(path, ticket())
	defer func() { w.CloseNow() }()
	opened := read(ctx, w)
	if opened["status"] != "running" || opened["session_id"] != id {
		panic("original shell unavailable")
	}
	epoch := opened["agent_epoch"].(string)
	seq := uint64(opened["next_sequence"].(float64))
	cursor := uint64(0)
	exchange := func(frame any) map[string]any { send(ctx, w, frame); return read(ctx, w) }
	input := func(command string) {
		r := exchange(map[string]any{"op": "input", "sequence": seq, "data": []byte(command)})
		if r["status"] != "running" || r["next_sequence"] != float64(seq+1) {
			panic("input not acknowledged")
		}
		seq++
	}
	await := func(marker string) {
		deadline := time.Now().Add(15 * time.Second)
		var output []byte
		for time.Now().Before(deadline) {
			r := exchange(map[string]any{"op": "read", "cursor": cursor, "max_bytes": 4096})
			if r["status"] != "running" {
				panic("shell stopped")
			}
			cursor = uint64(r["next_offset"].(float64))
			if raw, ok := r["data"].(string); ok {
				b, _ := json.Marshal(raw)
				var data []byte
				must(json.Unmarshal(b, &data))
				output = append(output, data...)
			}
			if bytes.Contains(bytes.ReplaceAll(output, []byte("\r\n"), []byte("\n")), []byte(marker)) {
				return
			}
			if len(output) > 65536 {
				panic("output exceeded bound")
			}
			time.Sleep(50 * time.Millisecond)
		}
		panic("marker absent")
	}
	fixtureStage = mode + "_setup"
	input("stty -echo; cd /data; export GATEWAY_CRASH_TEST=preserved; test ! -e " + marker + " && printf '\\122\\105\\101\\104\\131\\012'\n")
	await("READY\n")
	pending := map[string]any{"op": "input", "sequence": seq, "data": []byte("printf x >> " + marker + "\n")}
	fixtureStage = mode + "_send"
	send(ctx, w, pending) // Deliberately do not consume this mutation's response.
	fmt.Println(`{"stage":"mutation_sent_unacknowledged","completed":true}`)
	fixtureStage = mode + "_wait_restart"
	waitSignal(ctx, scan, mode+"-restarted")
	w.CloseNow()
	fixtureStage = mode + "_reconnect"
	w = c.attach(path, ticket())
	opened = read(ctx, w)
	if opened["status"] != "running" || opened["session_id"] != id || opened["agent_epoch"] != epoch {
		panic("original identity not recovered")
	}
	if !recoverySequence(opened["next_sequence"], seq) {
		panic("pending sequence cannot recover")
	}
	fixtureStage = mode + "_exact_replay"
	replayed := exchange(pending)
	if replayed["session_id"] != id || replayed["agent_epoch"] != epoch {
		panic("replay identity mismatch")
	}
	outcome := "unknown"
	confirmed := false
	if replayed["status"] == "running" {
		if replayed["next_sequence"] != float64(seq+1) {
			panic("replay sequence mismatch")
		}
		seq++
		fixtureStage = mode + "_marker"
		input("test \"$PWD\" = /data && test \"$GATEWAY_CRASH_TEST\" = preserved && test \"$(wc -c < " + marker + ")\" = 1 && printf '\\117\\116\\103\\105\\012'\n")
		await("ONCE\n")
		outcome = "exactly_once"
		confirmed = true
		r := exchange(map[string]any{"op": "close"})
		if r["status"] != "closed" {
			panic("close unconfirmed")
		}
	} else if replayed["status"] != "unknown" || replayed["error_code"] != "outcome_unknown" {
		panic("unexpected replay outcome")
	}
	w.CloseNow()
	must(json.NewEncoder(os.Stdout).Encode(map[string]any{"stage": mode + "_recovery", "completed": true, "outcome": outcome, "same_epoch": true, "same_shell": confirmed, "exact_replay_once": true, "no_replacement": true, "marker_exactly_once": confirmed}))
	fixtureStage = mode + "_wait_cold"
	waitSignal(ctx, scan, "restart-complete")
	fixtureStage = mode + "_cold_incarnation"
	r, e := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.Origin+path, nil)
	must(e)
	r.Header.Set("Origin", c.cfg.Origin)
	response, e := c.http.Do(r)
	must(e)
	defer response.Body.Close()
	if response.StatusCode != 409 {
		panic("stale incarnation accepted")
	}
	fmt.Println(`{"stage":"after_restart","completed":true,"old_incarnation_denied":true}`)
}

func recoverySequence(value any, pending uint64) bool {
	n, ok := value.(float64)
	return ok && pending > 0 && pending < 1<<53 && (n == float64(pending) || n == float64(pending+1))
}

func crashMode(cfg config) (string, error) {
	count := 0
	for _, enabled := range []bool{cfg.GatewayCrash, cfg.NodeCrash, cfg.GuestCrash} {
		if enabled {
			count++
		}
	}
	if count > 1 {
		return "", errors.New("crash modes are mutually exclusive")
	}
	if cfg.GuestCrash {
		return "guest", nil
	}
	if cfg.NodeCrash {
		return "node", nil
	}
	if cfg.GatewayCrash {
		return "gateway", nil
	}
	return "", nil
}

func guestProbePath(nonce string) string {
	if len(nonce) != 32 {
		panic("invalid probe identity")
	}
	for _, c := range nonce {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			panic("invalid probe identity")
		}
	}
	return "/data/guest-crash-" + nonce + ".pid"
}
func guestCrash(ctx context.Context, c *client, scan *bufio.Scanner) {
	fixtureStage = "guest_create"
	base := "/v1/projects/" + c.cfg.Project + "/machines/" + c.cfg.Machine + "/terminals"
	var random [16]byte
	_, e := rand.Read(random[:])
	must(e)
	nonce := hex.EncodeToString(random[:])
	probe := guestProbePath(nonce)
	create := func(key string) string {
		r := c.request(base, map[string]any{"key": key, "open_spec": map[string]int{"rows": 24, "cols": 80, "idle_timeout_ms": 600000, "max_lifetime_ms": 900000}}, 202)
		return r["terminal"].(map[string]any)["id"].(string)
	}
	attach := func(id string) *websocket.Conn {
		path := base + "/" + id
		token := c.request(path+"/tickets", map[string]string{"mode": "control"}, 201)["ticket"].(string)
		return c.attach(path, token)
	}
	oldID := create("guest-old-" + nonce)
	w := attach(oldID)
	defer func() { w.CloseNow() }()
	opened := read(ctx, w)
	if opened["status"] != "running" || opened["session_id"] != oldID {
		panic("old shell unavailable")
	}
	oldEpoch, validEpoch := guestEpoch(opened["agent_epoch"])
	if !validEpoch {
		panic("invalid original epoch")
	}
	// No pending mutation is carried across guest-agent ownership loss.
	prove := func(command, marker string, sequence uint64) {
		send(ctx, w, map[string]any{"op": "input", "sequence": sequence, "data": []byte(command)})
		r := read(ctx, w)
		if r["status"] != "running" || r["next_sequence"] != float64(sequence+1) {
			panic("shell input unconfirmed")
		}
		cursor := uint64(0)
		deadline := time.Now().Add(15 * time.Second)
		var output []byte
		for time.Now().Before(deadline) {
			send(ctx, w, map[string]any{"op": "read", "cursor": cursor, "max_bytes": 4096})
			r = read(ctx, w)
			if r["status"] != "running" {
				panic("shell read failed")
			}
			cursor = uint64(r["next_offset"].(float64))
			if raw, ok := r["data"].(string); ok {
				b, _ := json.Marshal(raw)
				var data []byte
				must(json.Unmarshal(b, &data))
				output = append(output, data...)
			}
			if bytes.Contains(bytes.ReplaceAll(output, []byte("\r\n"), []byte("\n")), []byte(marker)) {
				return
			}
			if len(output) > 65536 {
				panic("output bound")
			}
			time.Sleep(50 * time.Millisecond)
		}
		panic("shell proof absent")
	}
	fixtureStage = "guest_setup"
	prove("stty -echo; test ! -e "+probe+" && printf '%s\\n' $$ > "+probe+" && printf '\\122\\105\\101\\104\\131\\012'\n", "READY\n", uint64(opened["next_sequence"].(float64)))
	w.CloseNow()
	must(json.NewEncoder(os.Stdout).Encode(map[string]any{"stage": "guest_ready", "completed": true, "shell_probe_path": probe}))
	fixtureStage = "guest_wait_restart"
	waitSignal(ctx, scan, "guest-restarted")
	fixtureStage = "guest_old_terminal"
	w = attach(oldID)
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	_, _, denied := w.Read(short)
	timedOut := short.Err() != nil
	cancel()
	w.CloseNow()
	if denied == nil || timedOut {
		panic("old terminal not promptly denied")
	}
	fixtureStage = "guest_new_terminal"
	newID := create("guest-new-" + nonce)
	if newID == oldID {
		panic("terminal identity reused")
	}
	w = attach(newID)
	opened = read(ctx, w)
	newEpoch, validEpoch := guestEpoch(opened["agent_epoch"])
	if opened["status"] != "running" || opened["session_id"] != newID || !validEpoch || newEpoch == oldEpoch {
		panic("guest epoch not replaced")
	}
	fixtureStage = "guest_new_shell"
	prove("stty -echo; printf '\\116\\105\\127\\012'\n", "NEW\n", uint64(opened["next_sequence"].(float64)))
	send(ctx, w, map[string]string{"op": "close"})
	closed := read(ctx, w)
	if closed["status"] != "closed" {
		panic("new shell close unconfirmed")
	}
	w.CloseNow()
	fmt.Println(`{"stage":"guest_recovery","completed":true,"fresh_epoch":true,"old_terminal_denied":true,"explicit_new_terminal":true,"no_old_replay":true}`)
	fixtureStage = "guest_wait_cold"
	waitSignal(ctx, scan, "restart-complete")
	fixtureStage = "guest_cold_incarnation"
	r, e := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.Origin+base+"/"+oldID, nil)
	must(e)
	r.Header.Set("Origin", c.cfg.Origin)
	response, e := c.http.Do(r)
	must(e)
	defer response.Body.Close()
	if response.StatusCode != 409 {
		panic("old incarnation accepted")
	}
	fmt.Println(`{"stage":"after_restart","completed":true,"old_incarnation_denied":true}`)
}

func guestEpoch(value any) (string, bool) {
	s, ok := value.(string)
	if !ok || len(s) != 32 {
		return "", false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false
		}
	}
	return s, true
}
