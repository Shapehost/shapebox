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
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/coder/websocket"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type config struct {
	Origin, CA, Password, Project, Machine, Email string
	Generation                                    int64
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
	b, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
	must(e)
	if len(b) > 65536 {
		panic("response bound")
	}
	must(json.Unmarshal(b, &out))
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
	c := &client{cfg: cfg, ctx: ctx, http: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }, Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}}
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
			json.NewEncoder(os.Stdout).Encode(map[string]any{"completed": false, "stage": fixtureStage})
			os.Exit(1)
		}
	}()
	scan := bufio.NewScanner(os.Stdin)
	scan.Buffer(make([]byte, 4096), 16384)
	if !scan.Scan() {
		panic("configuration")
	}
	var cfg config
	must(json.Unmarshal(scan.Bytes(), &cfg))
	must(validateConfig(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fixtureStage = "login"
	c := login(cfg, ctx)
	base := "/v1/projects/" + cfg.Project + "/machines/" + cfg.Machine
	fixtureStage = "fresh_terminal"
	created := c.request(base+"/terminals", map[string]any{"key": "idle-wake-terminal-proof", "open_spec": map[string]int{"rows": 24, "cols": 80, "idle_timeout_ms": 60000, "max_lifetime_ms": 600000}}, 202)
	terminal := created["terminal"].(map[string]any)
	if terminal["machine_generation"] != float64(cfg.Generation) {
		panic("generation")
	}
	path := base + "/terminals/" + terminal["id"].(string)
	ticket := c.request(path+"/tickets", map[string]string{"mode": "control"}, 201)["ticket"].(string)
	fresh := c.request(path, nil, 200)
	if epoch, ok := fresh["agent_epoch"].(string); !ok || epoch == "" {
		panic("epoch")
	}
	var rec machines.TerminalSession
	rawRec, _ := json.Marshal(fresh)
	must(json.Unmarshal(rawRec, &rec))
	openRequest, e := rec.OpenRequest()
	must(e)
	fixtureStage = "attach"
	w := c.attach(path, ticket)
	defer w.CloseNow()
	opened := read(ctx, w)
	openResult := decodeResult(opened)
	must(openResult.ValidateFor(openRequest))
	if openResult.Status != "running" || openResult.NextSequence < 1 {
		panic("open not running")
	}
	sequence := openResult.NextSequence
	before := c.request(base+"/idle-policy", nil, 200)["last_activity_at"]
	frame := map[string]any{"op": "input", "sequence": sequence, "data": []byte("printf '\\111\\104\\114\\105\\137\\117\\113\\012'\n")}
	send(ctx, w, frame)
	inputAck := decodeResult(read(ctx, w))
	must(validateInputAck(inputAck, rec.ID, rec.AgentEpoch, sequence+1))
	after := c.request(base+"/idle-policy", nil, 200)["last_activity_at"]
	if after == nil || after == before {
		panic("activity did not advance")
	}
	send(ctx, w, frame)
	replayAck := decodeResult(read(ctx, w))
	must(validateInputAck(replayAck, rec.ID, rec.AgentEpoch, sequence+1))
	if replayAck.RequestSHA256 != inputAck.RequestSHA256 {
		panic("replay request identity")
	}
	if c.request(base+"/idle-policy", nil, 200)["last_activity_at"] != after {
		panic("replay activity")
	}
	fixtureStage = "output"
	cursor := float64(0)
	var output []byte
	matched := false
	for n := 0; n < 100; n++ {
		send(ctx, w, map[string]any{"op": "read", "cursor": cursor, "max_bytes": 4096})
		r := read(ctx, w)
		q := openRequest
		q.Op = "read"
		q.Open = nil
		q.Cursor = uint64(cursor)
		q.MaxBytes = 4096
		proof := decodeResult(r)
		must(proof.ValidateFor(q))
		if proof.Status != "running" {
			panic("read not running")
		}
		cursor = r["next_offset"].(float64)
		if encoded, ok := r["data"].(string); ok {
			var b []byte
			raw, _ := json.Marshal(encoded)
			must(json.Unmarshal(raw, &b))
			output = append(output, b...)
		}
		if len(output) > 65536 {
			panic("output bound")
		}
		if bytes.Contains(output, []byte("IDLE_OK")) {
			matched = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !matched {
		panic("output absent")
	}
	if c.request(base+"/idle-policy", nil, 200)["last_activity_at"] != after {
		panic("passive activity")
	}
	send(ctx, w, map[string]any{"op": "close"})
	closeAck := decodeResult(read(ctx, w))
	closeRequest := openRequest
	closeRequest.Op = "close"
	closeRequest.Open = nil
	must(closeAck.ValidateFor(closeRequest))
	must(validateCloseAck(closeAck))
	w.CloseNow()
	closed := false
	for n := 0; n < 50; n++ {
		if c.request(path, nil, 200)["phase"] == "closed" {
			closed = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !closed {
		panic("terminal metadata not closed")
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"completed": true, "fresh_generation": cfg.Generation, "fresh_epoch": fresh["agent_epoch"], "input_output": true, "activity_advanced_once": true, "replay_and_poll_passive": true, "closed": true})
}

func validateConfig(c config) error {
	u, e := url.Parse(c.Origin)
	id := regexp.MustCompile(`^[0-9a-f]{32}$`)
	if e != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || !id.MatchString(c.Project) || !id.MatchString(c.Machine) || c.Generation < 2 || c.Password == "" || c.CA == "" {
		return errors.New("invalid private lab configuration")
	}
	return nil
}

func decodeResult(row map[string]any) guestpty.Result {
	b, e := json.Marshal(row)
	must(e)
	var r guestpty.Result
	must(json.Unmarshal(b, &r))
	return r
}
func validateInputAck(r guestpty.Result, session, epoch string, next uint64) error {
	if r.Version != guestpty.Version || r.SessionID != session || r.AgentEpoch != epoch || r.Status != "running" || r.ErrorCode != "" || r.Closed || r.ExitCode != nil || r.WriterLease != "" || r.NextSequence != next || len(r.Data) != 0 || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(r.RequestSHA256) {
		return errors.New("invalid input acknowledgement")
	}
	return nil
}
func validateCloseAck(r guestpty.Result) error {
	if (r.Status != "closed" && r.Status != "exited") || !r.Closed || r.ErrorCode != "" {
		return errors.New("terminal close not confirmed")
	}
	return nil
}
