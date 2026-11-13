// Disposable lab-only client. Credentials and terminal bytes remain in memory.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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

type config struct{ Origin, CA, Password, Project, Machine, Email string }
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
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	fixtureStage = "login"
	c := login(cfg, ctx)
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
