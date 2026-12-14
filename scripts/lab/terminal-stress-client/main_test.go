package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const (
	runID      = "lw2-20261201-s1"
	boot       = "d7a1d856-0f6c-4926-9782-064907e41b68"
	stressProj = "11111111111111111111111111111111"
	stressMach = "22222222222222222222222222222222"
	obsProj    = "33333333333333333333333333333333"
	obsMach    = "44444444444444444444444444444444"
)

// fakeCP is the terminal API and attach socket. Calls of the stress project
// take its one slot of the node window in turn, as the node relay's project
// share does (BRW-81), and no stream closes. mode changes that rule:
// old_bound closes a stress call that finds two in flight 4429 capacity (the
// per-node bound before BRW-81), observer_hit closes the observer 4429,
// observer_stall stops answering the observer, server_error closes each
// stress stream 4500 at its tenth call, starve never answers the first stress
// stream.
type fakeCP struct {
	mode     string
	inflight atomic.Int32
	share    sync.Mutex
	mu       sync.Mutex
	created  int
	cookies  map[string]bool
}

func (f *fakeCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c, e := r.Cookie("__Host-shapebox")
	if e != nil || !f.cookies[c.Value] || r.Header.Get("Origin") == "" {
		http.Error(w, "unauthorized", 401)
		return
	}
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	stress := p[0] == stressProj
	if (stress && c.Value != "stress-cookie") || (!stress && c.Value != "observer-cookie") {
		http.Error(w, "foreign", 403)
		return
	}
	switch {
	case r.Method == "POST" && len(p) == 4:
		if r.Header.Get("X-CSRF-Token") == "" {
			http.Error(w, "csrf", 403)
			return
		}
		f.mu.Lock()
		f.created++
		id := fmt.Sprintf("%032x", f.created)
		f.mu.Unlock()
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(map[string]any{"terminal": map[string]string{"id": id}})
	case r.Method == "POST" && len(p) == 6 && p[5] == "tickets":
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"ticket": "ticket-secret-" + p[4]})
	case r.Method == "GET" && len(p) == 6 && p[5] == "attach":
		ws, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{protocol}, InsecureSkipVerify: true})
		if e != nil {
			return
		}
		defer ws.CloseNow()
		ctx := r.Context()
		if _, b, e := ws.Read(ctx); e != nil || !bytes.Contains(b, []byte("ticket-secret-"+p[4])) {
			ws.Close(4401, "unauthorized")
			return
		}
		ws.Write(ctx, websocket.MessageText, []byte(`{"status":"running","next_sequence":1}`))
		offset := 0
		for {
			_, b, e := ws.Read(ctx)
			if e != nil {
				return
			}
			// Every stream must advance its own cursor, including the observer.
			var read struct {
				Op       string
				Cursor   *int
				MaxBytes int `json:"max_bytes"`
			}
			if json.Unmarshal(b, &read) != nil || read.Op != "read" || read.Cursor == nil || *read.Cursor != offset || read.MaxBytes != 4096 {
				ws.Close(4002, "invalid_message")
				return
			}
			if !stress && f.mode == "observer_stall" && offset >= 9 {
				<-ctx.Done() // answers three calls, then never again
				return
			}
			if !stress && f.mode == "observer_hit" {
				ws.Close(4429, "capacity")
				return
			}
			if stress && f.mode == "starve" && p[4] == fmt.Sprintf("%032x", 2) {
				<-ctx.Done() // the first stress stream is never answered
				return
			}
			if stress && f.mode == "server_error" && offset >= 27 {
				ws.Close(4500, "server_error")
				return
			}
			if stress && f.mode == "old_bound" {
				n := f.inflight.Add(1)
				time.Sleep(2 * time.Millisecond)
				f.inflight.Add(-1)
				if n > 2 {
					ws.Close(4429, "capacity")
					return
				}
			} else if stress {
				f.share.Lock()
				time.Sleep(2 * time.Millisecond)
				f.share.Unlock()
			}
			offset += 3
			ws.Write(ctx, websocket.MessageText, []byte(fmt.Sprintf(`{"status":"running","next_offset":%d}`, offset)))
		}
	default:
		http.Error(w, "not found", 404)
	}
}

type env struct {
	dir, origin, ca, stressState, obsState string
	cp                                     *fakeCP
}

func private(t *testing.T) string {
	t.Helper()
	wd, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	// A temporary macOS checkout can be reached through /var. Create
	// fixtures under the physical path so Protected sees no symlinks.
	wd, e = filepath.EvalSymlinks(wd)
	if e != nil {
		t.Fatal(e)
	}
	d, e := os.MkdirTemp(wd, ".s1-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func setup(t *testing.T, mode string) env {
	cp := &fakeCP{mode: mode, cookies: map[string]bool{"stress-cookie": true, "observer-cookie": true}}
	srv := httptest.NewTLSServer(cp)
	t.Cleanup(srv.Close)
	d := private(t)
	ca := filepath.Join(d, "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600)
	ev := env{dir: d, origin: srv.URL, ca: ca, cp: cp}
	for i, who := range []string{"stress", "observer"} {
		s := filepath.Join(d, who)
		os.Mkdir(s, 0700)
		b, _ := json.Marshal(map[string]any{"version": 1, "origin": srv.URL, "user_id": strings.Repeat(fmt.Sprint(i+5), 32),
			"cookie": who + "-cookie", "csrf": "csrf-" + who, "expires_at": time.Now().Add(time.Hour)})
		os.WriteFile(filepath.Join(s, "session.json"), b, 0600)
		if who == "stress" {
			ev.stressState = s
		} else {
			ev.obsState = s
		}
	}
	return ev
}

func (ev env) args(over map[string]string) []string {
	a := map[string]string{"origin": ev.origin, "ca-file": ev.ca, "receipt": filepath.Join(ev.dir, "receipt.json"),
		"state-dir": ev.stressState, "project": stressProj, "machine": stressMach, "observer-state-dir": ev.obsState,
		"observer-project": obsProj, "observer-machine": obsMach, "streams": "4", "duration": "10s", "run": runID,
		"boot-id": boot, "lab-confirm": "s1:" + stressMach + ":" + runID}
	for k, v := range over {
		a[k] = v
	}
	out := []string{}
	for k, v := range a {
		if v != "-" {
			out = append(out, "--"+k+"="+v)
		}
	}
	return out
}

func receipt(t *testing.T, ev env) map[string]any {
	b, e := os.ReadFile(filepath.Join(ev.dir, "receipt.json"))
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(b, []byte("cookie")) || bytes.Contains(b, []byte("ticket-secret")) || bytes.Contains(b, []byte("csrf-")) {
		t.Fatal("a secret reached the receipt")
	}
	var r map[string]any
	json.Unmarshal(b, &r)
	return r
}

func TestShareHeldWhileTheObserverContinues(t *testing.T) {
	ev := setup(t, "")
	var out bytes.Buffer
	if code := run(ev.args(nil), &out); code != 0 {
		t.Fatal(code, out.String())
	}
	r := receipt(t, ev)
	for key, want := range map[string]any{
		"verdict": "share_held", "case": "S1", "run": runID, "boot_id": boot,
		"project": stressProj, "machine": stressMach, "observer_project": obsProj,
		"observer_machine": obsMach, "streams": float64(4), "duration_s": float64(10),
	} {
		if r[key] != want {
			t.Errorf("receipt %s = %v, want %v", key, r[key], want)
		}
	}
	obs := r["observer"].(map[string]any)
	if obs["role"] != "observer" || obs["close_code"].(float64) != 0 || obs["calls_ok"].(float64) < 10 || obs["slowest_call_ms"] == nil {
		t.Fatal("observer", obs)
	}
	streams := r["stress"].([]any)
	if len(streams) != 4 {
		t.Fatalf("got %d stress streams, want 4", len(streams))
	}
	for i, s := range streams {
		if m := s.(map[string]any); m["role"] != "stress" || m["index"] != float64(i) || m["close_code"].(float64) != 0 || m["calls_ok"].(float64) < 10 {
			t.Fatal("stress stream", m)
		}
	}
	if strings.Contains(out.String(), "cookie") {
		t.Fatal("a secret reached the output")
	}
}

func TestDeviationsAreReported(t *testing.T) {
	for mode, want := range map[string]string{"old_bound": "CAPACITY_CLOSE", "observer_hit": "OBSERVER_AFFECTED",
		"observer_stall": "OBSERVER_AFFECTED", "server_error": "UNEXPECTED_CLOSE", "starve": "STRESS_STARVED"} {
		t.Run(mode, func(t *testing.T) {
			ev := setup(t, mode)
			var over map[string]string
			if mode == "observer_stall" {
				// The stall must outlast the 10 s per-call bound inside the window.
				over = map[string]string{"duration": "15s"}
			}
			var out bytes.Buffer
			if code := run(ev.args(over), &out); code != 3 {
				t.Fatal(code, out.String())
			}
			if v := receipt(t, ev)["verdict"]; v != want {
				t.Fatal(v)
			}
		})
	}
}

func TestEndOfWindowIsNotATransportError(t *testing.T) {
	done, cancel := context.WithCancel(context.Background())
	cancel()
	s := &stream{}
	s.end(done, errors.New("failed to read frame: use of closed network connection"), time.Now())
	if s.Error != "" || s.CloseCode != 0 {
		t.Fatal("window end recorded as a failure", s)
	}
	s = &stream{}
	s.end(context.Background(), errors.New("connection reset"), time.Now())
	if s.Error != "transport" {
		t.Fatal("a transport failure inside the window was not recorded")
	}
	s = &stream{}
	s.end(context.Background(), context.DeadlineExceeded, time.Now())
	if s.Error != "call_timeout" {
		t.Fatal("a per-call timeout inside the window was not recorded", s)
	}
	s = &stream{}
	s.end(done, websocket.CloseError{Code: 4429, Reason: "capacity"}, time.Now())
	if s.CloseCode != 4429 || s.CloseReason != "capacity" {
		t.Fatal("a typed close at the window end was lost")
	}
}

func TestVerdictRules(t *testing.T) {
	ok := &stream{CallsOK: 5}
	cap := &stream{CloseCode: 4429, CloseReason: "capacity"}
	if v, c := verdict([]*stream{{CallsOK: 1}, {CallsOK: 9}}, ok); v != "share_held" || c != 0 {
		t.Fatal(v)
	}
	for _, tc := range []struct {
		stress []*stream
		obs    *stream
		want   string
	}{
		{[]*stream{{CallsOK: 1}}, &stream{CallsOK: 0}, "OBSERVER_AFFECTED"},
		{[]*stream{{CallsOK: 1}}, &stream{CallsOK: 3, Error: "transport"}, "OBSERVER_AFFECTED"},
		{[]*stream{{CallsOK: 1}}, &stream{CallsOK: 3, CloseCode: 4429, CloseReason: "capacity"}, "OBSERVER_AFFECTED"},
		{[]*stream{cap}, &stream{CallsOK: 3, CloseCode: 4503}, "OBSERVER_AFFECTED"},
		{[]*stream{{CloseCode: 4429, CloseReason: "other"}}, ok, "UNEXPECTED_CLOSE"},
		{[]*stream{{CallsOK: 1, CloseCode: 4504, CloseReason: "node_timeout"}}, ok, "UNEXPECTED_CLOSE"},
		{[]*stream{cap, {Error: "transport"}}, ok, "UNEXPECTED_CLOSE"},
		{[]*stream{{CallsOK: 4}, {}}, ok, "STRESS_STARVED"},
		{[]*stream{{CallsOK: 4}, cap}, ok, "CAPACITY_CLOSE"},
	} {
		if v, c := verdict(tc.stress, tc.obs); v != tc.want || c != 3 {
			t.Fatal(tc.want, v)
		}
	}
}

func TestRefusesBeforeAnyRequest(t *testing.T) {
	ev := setup(t, "")
	for _, over := range []map[string]string{
		{"lab-confirm": "--lab-confirm=s1:" + stressMach + ":" + runID}, {"lab-confirm": "-"}, {"lab-confirm": "s1:" + obsMach + ":" + runID},
		{"run": "lw2-2026-1"}, {"boot-id": "-"}, {"streams": "5"}, {"streams": "1"}, {"duration": "121s"}, {"duration": "9s"},
		{"observer-project": stressProj}, {"observer-machine": stressMach}, {"observer-state-dir": ev.stressState},
		{"origin": "https://lab02.test:18443"}, {"receipt": "-"}, {"project": "x"},
	} {
		var out bytes.Buffer
		if code := run(ev.args(over), &out); code != 2 || strings.TrimSpace(out.String()) != "refused: invalid fault client input" {
			t.Fatal(over, code, out.String())
		}
	}
	os.Chmod(filepath.Join(ev.stressState, "session.json"), 0644)
	var out bytes.Buffer
	if code := run(ev.args(nil), &out); code != 2 {
		t.Fatal("readable session accepted")
	}
	if ev.cp.created != 0 {
		t.Fatal("a refused run created a terminal")
	}
	if _, e := os.Stat(filepath.Join(ev.dir, "receipt.json")); e == nil {
		t.Fatal("a refused run wrote a receipt")
	}
}
