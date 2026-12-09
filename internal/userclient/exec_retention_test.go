package userclient

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExecRetentionKeepsLegacyAndUnknownAndFencesRollback(t *testing.T) {
	dir := privateDir(t)
	s, e := openStorage(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.close()
	now := time.Unix(1800000000, 0)
	issued := now.Add(-time.Hour).Unix()
	for i := 0; i < 1024; i++ {
		name := fmt.Sprintf("exec-v2-%010d-%032x", issued, i)
		v := execRequestIdentity{Version: 2, Window: issued, Terminal: i != 0, Kind: "guest_exec", Key: fmt.Sprintf("exec-v2-%010d-%064x", issued, i)}
		if e = s.write("request-exec-"+name+".json", v); e != nil {
			t.Fatal(e)
		}
	}
	if e = s.write("request-start-legacy.json", map[string]string{"key": "durable"}); e != nil {
		t.Fatal(e)
	}
	floor, e := s.compactExecRequests(now)
	if e != nil {
		t.Fatal(e)
	}
	entries, _ := os.ReadDir(dir)
	count := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "request-") {
			count++
		}
	}
	if count != 2 {
		t.Fatal("expected legacy plus unknown", count)
	}
	if _, e = os.Stat(filepath.Join(dir, "request-start-legacy.json")); e != nil {
		t.Fatal(e)
	}
	again, e := s.compactExecRequests(now.Add(-2 * time.Hour))
	if e != nil || again != floor {
		t.Fatal("floor regressed", again, e)
	}
	if e = s.requestBudget(); e != nil {
		t.Fatal("capacity not reclaimed", e)
	}
}

func TestExpiredExecNameCannotRegenerateAfterLocalCollection(t *testing.T) {
	dir := privateDir(t)
	s, e := openStorage(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.close()
	now := time.Now()
	issued := now.Add(-time.Hour).Unix()
	name := fmt.Sprintf("exec-v2-%010d-%032x", issued, 1)
	saved := execRequestIdentity{Version: 2, Window: issued, Terminal: true, Kind: "guest_exec", Key: fmt.Sprintf("exec-v2-%010d-%064x", issued, 1)}
	if e = s.write("request-exec-"+name+".json", saved); e != nil {
		t.Fatal(e)
	}
	if _, e = s.compactExecRequests(now); e != nil {
		t.Fatal(e)
	}
	c := &Client{store: s, session: session{Cookie: "cookie", CSRF: "csrf", UserID: "user", ExpiresAt: now.Add(time.Hour)}}
	input := ExecInput{Argv: []string{"/bin/true"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024}
	if _, e = c.Exec(context.Background(), name, strings.Repeat("a", 32), strings.Repeat("b", 32), input); e == nil {
		t.Fatal("collected identity regenerated")
	}
	if _, e = os.Stat(filepath.Join(dir, "request-exec-"+name+".json")); !os.IsNotExist(e) {
		t.Fatal("old request recreated", e)
	}
}

func TestV2ExecReplayTerminalObservationAndCollection(t *testing.T) {
	project, machine, id := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	var keys []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		record := machines.ExecRecord{ID: id, ProjectID: project, MachineID: machine, Status: "completed", CommandSHA256: strings.Repeat("d", 64)}
		if r.Method == "GET" {
			json.NewEncoder(w).Encode(record)
			return
		}
		var body struct {
			Key string `json:"key"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		keys = append(keys, body.Key)
		json.NewEncoder(w).Encode(map[string]any{"exec": record, "replayed": len(keys) > 1})
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "exec@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	name := fmt.Sprintf("exec-v2-%010d-%s", now.Unix(), strings.Repeat("e", 32))
	input := ExecInput{Argv: []string{"/bin/true"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024}
	for i := 0; i < 2; i++ {
		if _, e := c.Exec(context.Background(), name, project, machine, input); e != nil {
			t.Fatal(e)
		}
	}
	if len(keys) != 2 || keys[0] != keys[1] || !strings.HasPrefix(keys[0], "exec-v2-") {
		t.Fatal("unstable key", keys)
	}
	if _, e := c.WaitExec(context.Background(), project, machine, id, time.Second); e != nil {
		t.Fatal(e)
	}
	if _, e := c.store.compactExecRequests(now.Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	// Current wall clock is now behind the persisted future rejection floor.
	if _, e := c.Exec(context.Background(), name, project, machine, input); e == nil {
		t.Fatal("collected request regenerated")
	}
	if len(keys) != 2 {
		t.Fatal("expired identity reached API")
	}
}

func TestLegacyReservedPrefixNamesRetainOriginalBinding(t *testing.T) {
	project, machine, id := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	var key string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		var body struct {
			Key string `json:"key"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		if key != "" && key != body.Key {
			t.Error("legacy key changed")
		}
		key = body.Key
		json.NewEncoder(w).Encode(map[string]any{"exec": machines.ExecRecord{ID: id, ProjectID: project, MachineID: machine}})
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	defer c.Close()
	if e := c.Login(context.Background(), "exec@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	input := ExecInput{Argv: []string{"/bin/true"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024}
	if _, e := c.Exec(context.Background(), "legacy", project, machine, input); e != nil {
		t.Fatal(e)
	}
	previous := "legacy"
	for _, name := range []string{"exec-v2-malformed", "exec-v2-1700000000-" + strings.Repeat("a", 32), fmt.Sprintf("exec-v2-%010d-%s", time.Now().Unix(), strings.Repeat("b", 32))} {
		if e := os.Rename(filepath.Join(dir, "request-exec-"+previous+".json"), filepath.Join(dir, "request-exec-"+name+".json")); e != nil {
			t.Fatal(e)
		}
		if _, e := c.Exec(context.Background(), name, project, machine, input); e != nil {
			t.Fatal(name, e)
		}
		if _, e := c.store.compactExecRequests(time.Now().Add(time.Hour)); e != nil {
			t.Fatal(e)
		}
		previous = name
	}
}
