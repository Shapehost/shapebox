package labnetwork

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func serverFixture(t *testing.T) (Config, []byte) {
	t.Helper()
	base, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(base, "journal")
	if e = os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	credential := filepath.Join(base, "credential")
	if e = os.WriteFile(credential, []byte(strings.Repeat("a1", 32)+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	secret, e := ReadSecret(credential)
	if e != nil {
		t.Fatal(e)
	}
	return Config{StateDirectory: state, CredentialFile: credential, RunID: strings.Repeat("b", 32), PayloadBytes: 1024, MaxSequence: 4, MaxConcurrency: 2}, secret
}
func exchangeHTTP(t *testing.T, server *httptest.Server, q ExchangeRequest, secret []byte, mutate func(*http.Request)) (int, []byte) {
	t.Helper()
	body, e := json.Marshal(q)
	if e != nil {
		t.Fatal(e)
	}
	signature, e := RequestMAC(q, secret)
	if e != nil {
		t.Fatal(e)
	}
	r, e := http.NewRequest("POST", server.URL+ExchangePath, bytes.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", AuthorizationScheme+" "+signature)
	if mutate != nil {
		mutate(r)
	}
	response, e := server.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(response.Body, MaxWireBytes+1))
	if e != nil {
		t.Fatal(e)
	}
	return response.StatusCode, raw
}
func TestServerDurableReplayRestartAndLimits(t *testing.T) {
	cfg, key := serverFixture(t)
	cfg.MaxSequence = 2
	s, e := NewServer(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if other, e := NewServer(cfg); e != ErrBusy || other != nil {
		t.Fatal("second writer admitted", e)
	}
	h := httptest.NewServer(s)
	one, _ := NewRequest(cfg.RunID, 1, cfg.PayloadBytes)
	status, first := exchangeHTTP(t, h, one, key, nil)
	if status != 200 {
		t.Fatal(status, string(first))
	}
	var result ExchangeResponse
	if json.Unmarshal(first, &result) != nil || ValidateResponse(one, result, key) != nil {
		t.Fatal("invalid authenticated reply")
	}
	status, second := exchangeHTTP(t, h, one, key, nil)
	if status != 200 || !bytes.Equal(first, second) {
		t.Fatal("retry changed ack")
	}
	h.Close()
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	var stages []string
	s, e = newServer(cfg, func(stage string) error { stages = append(stages, stage); return nil })
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	h = httptest.NewServer(s)
	defer h.Close()
	if strings.Join(stages, ",") != "recovery-before-file-sync,recovery-after-file-sync,recovery-before-directory-sync,recovery-after-directory-sync" {
		t.Fatal("reopen did not complete durability", stages)
	}
	status, third := exchangeHTTP(t, h, one, key, nil)
	if status != 200 || !bytes.Equal(first, third) {
		t.Fatal("restart changed ack")
	}
	three, _ := NewRequest(cfg.RunID, 3, cfg.PayloadBytes)
	if status, _ = exchangeHTTP(t, h, three, key, nil); status != 409 {
		t.Fatal("quota", status)
	}
	two, _ := NewRequest(cfg.RunID, 2, cfg.PayloadBytes)
	if status, _ = exchangeHTTP(t, h, two, key, nil); status != 200 {
		t.Fatal("next", status)
	}
	if status, _ = exchangeHTTP(t, h, one, key, nil); status != 409 {
		t.Fatal("old sequence replayed", status)
	}
	if status, _ = exchangeHTTP(t, h, three, key, nil); status != 409 {
		t.Fatal("limit evicted state", status)
	}
	info, e := os.Stat(filepath.Join(cfg.StateDirectory, "state.json"))
	if e != nil || info.Size() > journalLimit {
		t.Fatal("journal bound", e)
	}
}
func TestServerRejectsUnauthenticatedOrAmbiguousRequests(t *testing.T) {
	cfg, key := serverFixture(t)
	s, e := NewServer(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	h := httptest.NewServer(s)
	defer h.Close()
	q, _ := NewRequest(cfg.RunID, 1, cfg.PayloadBytes)
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		want   int
	}{
		{"missing-auth", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"bearer-secret", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("a1", 32)) }, 401},
		{"wrong-signature", func(r *http.Request) { r.Header.Set("Authorization", AuthorizationScheme+" "+strings.Repeat("0", 64)) }, 401},
		{"duplicate-auth", func(r *http.Request) { r.Header.Add("Authorization", r.Header.Get("Authorization")) }, 401},
		{"query", func(r *http.Request) { r.URL.RawQuery = "run=other" }, 404},
		{"method", func(r *http.Request) { r.Method = "PUT" }, 405},
		{"path", func(r *http.Request) { r.URL.Path += "/" }, 404},
		{"encoding", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, 415},
		{"unknown-field", func(r *http.Request) {
			raw, _ := json.Marshal(q)
			raw = append(raw[:len(raw)-1], []byte(`,"force":true}`)...)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
		}, 400},
		{"trailing-object", func(r *http.Request) {
			raw, _ := json.Marshal(q)
			raw = append(raw, []byte("{}")...)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
		}, 400},
		{"changed-payload", func(r *http.Request) {
			altered := q
			altered.Payload = append([]byte{}, q.Payload...)
			altered.Payload[0] ^= 1
			raw, _ := json.Marshal(altered)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
		}, 400},
		{"oversized", func(r *http.Request) {
			raw := bytes.Repeat([]byte("x"), MaxWireBytes+1)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
		}, 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := exchangeHTTP(t, h, q, key, tc.mutate)
			if status != tc.want {
				t.Fatal(status, tc.want)
			}
			if bytes.Contains(body, []byte(strings.Repeat("a1", 32))) {
				t.Fatal("secret leaked")
			}
		})
	}
	foreign, _ := NewRequest(strings.Repeat("c", 32), 1, cfg.PayloadBytes)
	if status, _ := exchangeHTTP(t, h, foreign, key, nil); status != 409 {
		t.Fatal("foreign run", status)
	}
	larger, _ := NewRequest(cfg.RunID, 1, cfg.PayloadBytes+1)
	if status, _ := exchangeHTTP(t, h, larger, key, nil); status != 409 {
		t.Fatal("size drift", status)
	}
	skipped, _ := NewRequest(cfg.RunID, 2, cfg.PayloadBytes)
	if status, _ := exchangeHTTP(t, h, skipped, key, nil); status != 409 {
		t.Fatal("out of order", status)
	}
	if s.state.Sequence != 0 {
		t.Fatal("denied request advanced journal")
	}
}
func TestServerPersistenceFailuresNeverAcknowledgeAndRecoverSafely(t *testing.T) {
	for _, stage := range []string{"before-create", "before-file-sync", "after-file-sync", "before-rename", "after-rename", "before-directory-sync", "after-directory-sync"} {
		t.Run(stage, func(t *testing.T) {
			cfg, key := serverFixture(t)
			s, e := NewServer(cfg)
			if e != nil {
				t.Fatal(e)
			}
			s.fault = func(at string) error {
				if at == stage {
					return errors.New("injected")
				}
				return nil
			}
			h := httptest.NewServer(s)
			q, _ := NewRequest(cfg.RunID, 1, cfg.PayloadBytes)
			if status, _ := exchangeHTTP(t, h, q, key, nil); status != 503 {
				t.Fatal("uncertain commit acknowledged", status)
			}
			s.fault = nil
			if status, _ := exchangeHTTP(t, h, q, key, nil); status != 503 {
				t.Fatal("poisoned instance retried", status)
			}
			h.Close()
			s.Close()
			_, pendingErr := os.Stat(filepath.Join(cfg.StateDirectory, "state.next"))
			recovered, e := NewServer(cfg)
			if pendingErr == nil {
				if e != ErrJournal || recovered != nil {
					t.Fatal("partial file adopted", e)
				}
				return
			}
			if e != nil {
				t.Fatal("durable rename failed recovery", e)
			}
			defer recovered.Close()
			fresh := httptest.NewServer(recovered)
			defer fresh.Close()
			status, raw := exchangeHTTP(t, fresh, q, key, nil)
			if status != 200 {
				t.Fatal("recovered retry", status)
			}
			var out ExchangeResponse
			if json.Unmarshal(raw, &out) != nil || ValidateResponse(q, out, key) != nil {
				t.Fatal("recovered acknowledgement invalid")
			}
		})
	}
}
func TestServerReopenFailsClosedWhenRecoverySyncFails(t *testing.T) {
	for _, stage := range []string{"recovery-before-file-sync", "recovery-after-file-sync", "recovery-before-directory-sync", "recovery-after-directory-sync"} {
		t.Run(stage, func(t *testing.T) {
			cfg, key := serverFixture(t)
			s, e := NewServer(cfg)
			if e != nil {
				t.Fatal(e)
			}
			s.fault = func(at string) error {
				if at == "after-rename" {
					return errors.New("injected")
				}
				return nil
			}
			h := httptest.NewServer(s)
			q, _ := NewRequest(cfg.RunID, 1, cfg.PayloadBytes)
			if status, _ := exchangeHTTP(t, h, q, key, nil); status != 503 {
				t.Fatal(status)
			}
			h.Close()
			s.Close()
			recovered, e := newServer(cfg, func(at string) error {
				if at == stage {
					return errors.New("injected recovery")
				}
				return nil
			})
			if e != ErrJournal || recovered != nil {
				t.Fatal("failed recovery published server", e)
			}
			recovered, e = NewServer(cfg)
			if e != nil {
				t.Fatal(e)
			}
			defer recovered.Close()
			h = httptest.NewServer(recovered)
			defer h.Close()
			if status, _ := exchangeHTTP(t, h, q, key, nil); status != 200 {
				t.Fatal(status)
			}
		})
	}
}
func TestServerBoundedConcurrencyAndSameSequenceRace(t *testing.T) {
	cfg, key := serverFixture(t)
	cfg.MaxConcurrency = 1
	s, e := NewServer(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s.fault = func(stage string) error {
		if stage == "before-file-sync" {
			once.Do(func() { close(entered) })
			<-release
		}
		return nil
	}
	h := httptest.NewServer(s)
	defer h.Close()
	q, _ := NewRequest(cfg.RunID, 1, cfg.PayloadBytes)
	first := make(chan []byte, 1)
	go func() {
		status, raw := exchangeHTTP(t, h, q, key, nil)
		if status != 200 {
			t.Error("first request", status)
		}
		first <- raw
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("commit not entered")
	}
	if status, _ := exchangeHTTP(t, h, q, key, nil); status != 429 {
		t.Fatal("concurrency unbounded", status)
	}
	close(release)
	raw := <-first
	if status, replay := exchangeHTTP(t, h, q, key, nil); status != 200 || !bytes.Equal(raw, replay) {
		t.Fatal("replay changed after concurrent refusal")
	}
}
func TestServerRejectsUnsafeStateAndConfigurationDrift(t *testing.T) {
	for _, mutation := range []string{"credential-mode", "credential-symlink", "state-mode", "journal-mode", "journal-symlink", "journal-tamper", "foreign-file", "run-drift", "size-drift", "limit-drift", "secret-drift"} {
		t.Run(mutation, func(t *testing.T) {
			cfg, _ := serverFixture(t)
			s, e := NewServer(cfg)
			if e != nil {
				t.Fatal(e)
			}
			s.Close()
			path := filepath.Join(cfg.StateDirectory, "state.json")
			switch mutation {
			case "credential-mode":
				os.Chmod(cfg.CredentialFile, 0644)
			case "credential-symlink":
				original := cfg.CredentialFile
				cfg.CredentialFile += "-link"
				if e = os.Symlink(original, cfg.CredentialFile); e != nil {
					t.Fatal(e)
				}
			case "state-mode":
				os.Chmod(cfg.StateDirectory, 0755)
			case "journal-mode":
				os.Chmod(path, 0644)
			case "journal-symlink":
				other := path + "-old"
				os.Rename(path, other)
				os.Symlink(other, path)
			case "journal-tamper":
				raw, _ := os.ReadFile(path)
				raw = bytes.Replace(raw, []byte(`"sequence":0`), []byte(`"sequence":1`), 1)
				os.WriteFile(path, raw, 0600)
			case "foreign-file":
				os.WriteFile(filepath.Join(cfg.StateDirectory, "foreign"), []byte("untouched"), 0600)
			case "run-drift":
				cfg.RunID = strings.Repeat("d", 32)
			case "size-drift":
				cfg.PayloadBytes++
			case "limit-drift":
				cfg.MaxSequence++
			case "secret-drift":
				os.WriteFile(cfg.CredentialFile, []byte(strings.Repeat("f", 64)), 0600)
			}
			bad, e := NewServer(cfg)
			if e == nil || bad != nil {
				if bad != nil {
					bad.Close()
				}
				t.Fatal("unsafe configuration admitted")
			}
		})
	}
}
func TestResponseMACRejectsTamperingAndWrongSecret(t *testing.T) {
	cfg, key := serverFixture(t)
	s, e := NewServer(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	h := httptest.NewServer(s)
	defer h.Close()
	q, _ := NewRequest(cfg.RunID, 1, cfg.PayloadBytes)
	_, raw := exchangeHTTP(t, h, q, key, nil)
	var r ExchangeResponse
	if e = json.Unmarshal(raw, &r); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*ExchangeResponse){func(r *ExchangeResponse) { r.Sequence++ }, func(r *ExchangeResponse) { r.RunID = strings.Repeat("e", 32) }, func(r *ExchangeResponse) { r.Response = append([]byte{}, r.Response...); r.Response[0] ^= 1 }, func(r *ExchangeResponse) { r.CommittedAt = r.CommittedAt.Add(time.Second) }, func(r *ExchangeResponse) { r.MAC = strings.Repeat("0", 64) }} {
		bad := r
		mutate(&bad)
		if ValidateResponse(q, bad, key) == nil {
			t.Fatal("tampered acknowledgement accepted")
		}
	}
	if ValidateResponse(q, r, bytes.Repeat([]byte{7}, 32)) == nil {
		t.Fatal("wrong secret accepted")
	}
}
func TestServeBoundedListenerAndShutdown(t *testing.T) {
	cfg, _ := serverFixture(t)
	s, e := NewServer(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, l, nil) }()
	response, e := http.Get("http://" + l.Addr().String() + ExchangePath)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 405 {
		t.Fatal(response.StatusCode)
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("shutdown did not finish")
	}
}

func TestServerMissingOrReplacedPairNeverResets(t *testing.T) {
	for _, part := range []string{"owner.lock", "state.json"} {
		t.Run(part, func(t *testing.T) {
			cfg, key := serverFixture(t)
			s, e := NewServer(cfg)
			if e != nil {
				t.Fatal(e)
			}
			h := httptest.NewServer(s)
			q, _ := NewRequest(cfg.RunID, 1, cfg.PayloadBytes)
			if status, _ := exchangeHTTP(t, h, q, key, nil); status != 200 {
				t.Fatal(status)
			}
			if e = os.Remove(filepath.Join(cfg.StateDirectory, part)); e != nil {
				t.Fatal(e)
			}
			if status, _ := exchangeHTTP(t, h, q, key, nil); status != 503 {
				t.Fatal("missing owned path acknowledged", status)
			}
			h.Close()
			s.Close()
			if other, e := NewServer(cfg); e != ErrJournal || other != nil {
				t.Fatal("missing pair reset", e)
			}
			if _, e = os.Stat(filepath.Join(cfg.StateDirectory, part)); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("missing pair recreated", e)
			}
		})
	}
	for _, part := range []string{"owner.lock", "state.json"} {
		t.Run("replace-"+part, func(t *testing.T) {
			cfg, key := serverFixture(t)
			s, e := NewServer(cfg)
			if e != nil {
				t.Fatal(e)
			}
			h := httptest.NewServer(s)
			q, _ := NewRequest(cfg.RunID, 1, cfg.PayloadBytes)
			if status, _ := exchangeHTTP(t, h, q, key, nil); status != 200 {
				t.Fatal(status)
			}
			path := filepath.Join(cfg.StateDirectory, part)
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			replacement := filepath.Join(filepath.Dir(cfg.StateDirectory), "replacement")
			if e = os.WriteFile(replacement, raw, 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.Rename(replacement, path); e != nil {
				t.Fatal(e)
			}
			if status, _ := exchangeHTTP(t, h, q, key, nil); status != 503 {
				t.Fatal("replaced path acknowledged", status)
			}
			h.Close()
			s.Close()
			if part == "owner.lock" {
				if other, e := NewServer(cfg); e != ErrJournal || other != nil {
					t.Fatal("replacement lock adopted historical journal", e)
				}
			}
		})
	}
}
func TestServerInterruptedInitializationRequiresInspection(t *testing.T) {
	cfg, _ := serverFixture(t)
	s, e := newServer(cfg, func(stage string) error {
		if stage == "before-create" {
			return errors.New("injected")
		}
		return nil
	})
	if e != ErrJournal || s != nil {
		t.Fatal("initialization fault", e)
	}
	s, e = NewServer(cfg)
	if e != ErrJournal || s != nil {
		t.Fatal("abandoned initialization restarted", e)
	}
	if _, e = os.Stat(filepath.Join(cfg.StateDirectory, "state.json")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("missing state recreated")
	}
}

func TestServerConcurrentSameSequenceCommitsOnce(t *testing.T) {
	cfg, key := serverFixture(t)
	cfg.MaxConcurrency = 8
	s, e := NewServer(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	var commits atomic.Int32
	s.fault = func(stage string) error {
		if stage == "before-create" {
			commits.Add(1)
		}
		return nil
	}
	h := httptest.NewServer(s)
	defer h.Close()
	h.Client().Timeout = 3 * time.Second
	q, _ := NewRequest(cfg.RunID, 1, cfg.PayloadBytes)
	var group sync.WaitGroup
	start := make(chan struct{})
	results := make(chan []byte, 8)
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			status, raw := exchangeHTTP(t, h, q, key, nil)
			if status != 200 {
				t.Error("concurrent same sequence", status)
			}
			results <- raw
		}()
	}
	close(start)
	group.Wait()
	close(results)
	var first []byte
	for raw := range results {
		if first == nil {
			first = raw
		} else if !bytes.Equal(first, raw) {
			t.Fatal("concurrent request changed receipt")
		}
	}
	if commits.Load() != 1 {
		t.Fatal("duplicate durable effects", commits.Load())
	}
}

type queuedListener struct {
	queue    chan net.Conn
	done     chan struct{}
	once     sync.Once
	accepted atomic.Int32
}

func (q *queuedListener) Accept() (net.Conn, error) {
	select {
	case c := <-q.queue:
		q.accepted.Add(1)
		return c, nil
	case <-q.done:
		return nil, net.ErrClosed
	}
}
func (q *queuedListener) Close() error   { q.once.Do(func() { close(q.done) }); return nil }
func (q *queuedListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func TestListenerBoundsAcceptedConnectionsAndUnblocksOnClose(t *testing.T) {
	underlying := &queuedListener{queue: make(chan net.Conn, 3), done: make(chan struct{})}
	l := &limitedListener{Listener: underlying, sem: make(chan struct{}, 2), done: make(chan struct{})}
	defer l.Close()
	for i := 0; i < 3; i++ {
		server, peer := net.Pipe()
		underlying.queue <- server
		defer peer.Close()
	}
	first, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	second, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	third := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); third <- c }()
	select {
	case <-third:
		t.Fatal("accepted over socket limit")
	case <-time.After(20 * time.Millisecond):
	}
	if underlying.accepted.Load() != 2 {
		t.Fatal("underlying accept exceeded budget")
	}
	first.Close()
	select {
	case c := <-third:
		if c == nil {
			t.Fatal("released slot unavailable")
		}
		defer c.Close()
	case <-time.After(time.Second):
		t.Fatal("released slot stayed blocked")
	}
	waiting := make(chan error, 1)
	go func() { _, e := l.Accept(); waiting <- e }()
	l.Close()
	select {
	case e := <-waiting:
		if !errors.Is(e, net.ErrClosed) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("closed listener left blocked accept")
	}
}
