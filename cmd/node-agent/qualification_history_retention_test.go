package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// The fatal path of docs/cp-qualification-row-retention.md §3 through whole
// `node-agent run`: a node with a full qualification-history (1,024 records)
// whose control plane refuses its challenge (here with the typed
// qualification_history_full of A.1), and then a host generation change,
// which archives the key-only progress. Before A.2 that archive was a plain
// error: `run` exited, every restart met the same directory, and the 1-h
// certificate expired once the start limit stopped the unit. Now:
//   - the refusal is deferred with the node's constant reason text;
//   - the full history is deferred too, progress is kept and nothing new is
//     requested;
//   - once the records are 24 h old, the same archive prunes and succeeds,
//     and the node asks for a challenge on the new generation;
//   - SIGTERM still stops it cleanly, and no control-plane text is logged.
func TestRunSurvivesFullQualificationHistory(t *testing.T) {
	g1 := renewalTestGeneration()
	g2 := g1
	g2.Generation.BootID = "11111111-89ab-cdef-0123-456789abcdef"
	b, _ := json.Marshal(g2.Generation)
	h := sha256.Sum256(b)
	g2.SHA256 = hex.EncodeToString(h[:])
	cp := newRenewalAgentCP(t, g1.SHA256)
	cp.refuseChallenge, cp.refuseBody = 409, `{"error":"qualification_history_full"}`
	// A history 1,024 records full, all under 24 h old.
	history := filepath.Join(cp.state, "qualification-history")
	if e := os.MkdirAll(history, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(cp.state, 0700); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	for i := 0; i < 1024; i++ {
		path := filepath.Join(history, fmt.Sprintf("%032x.json", 0xb000000+i))
		if e := os.WriteFile(path, []byte(`{"version":1}`), 0600); e != nil {
			t.Fatal(e)
		}
		at := now.Add(-time.Hour - time.Duration(i)*time.Minute)
		if e := os.Chtimes(path, at, at); e != nil {
			t.Fatal(e)
		}
	}
	var generation atomic.Pointer[hostruntime.GenerationObservation]
	generation.Store(&g1)
	savedInterval, savedOverride := heartbeatInterval, overrideQualificationHelpers
	t.Cleanup(func() { heartbeatInterval, overrideQualificationHelpers = savedInterval, savedOverride })
	heartbeatInterval = 20 * time.Millisecond
	overrideQualificationHelpers = func(c *nodeclient.Client) {
		c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
		c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) {
			return *generation.Load(), nil
		}, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
			t.Error("smoke without a challenge")
			return hostruntime.Receipt{}, fmt.Errorf("unexpected")
		})
	}
	sigterm := func() {
		if e := syscall.Kill(os.Getpid(), syscall.SIGTERM); e != nil {
			t.Fatal(e)
		}
	}
	wait := func(what string, cond func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("not reached:", what)
			}
		}
	}
	var key string
	var full int64
	e, log := runStart(t, cp, func() bool { return cp.challenges.Load() >= 2 }, func() {
		// Progress holds only its refused key.
		key = string(editQualification(t, cp, nil)["key"])
		generation.Store(&g2)
		base := cp.heartbeats.Load()
		wait("heartbeats on the new generation", func() bool { return cp.heartbeats.Load() >= base+3 })
		full = cp.challenges.Load()
		base = cp.heartbeats.Load()
		wait("more heartbeats", func() bool { return cp.heartbeats.Load() >= base+3 })
		if cp.challenges.Load() != full {
			t.Error("challenge requested while the archive was refused")
		}
		if k := string(editQualification(t, cp, nil)["key"]); k != key {
			t.Error("progress changed while the archive was refused")
		}
		// A day later the oldest records are prunable. The records are aged
		// while the control plane holds every request (its handler takes
		// cp.mu), so no archive runs on a partly aged history: it would prune
		// only the records aged so far, fewer than 64, and still succeed. An
		// archive already past its heartbeat ends (refused, full) well
		// within the settle time, and the next heartbeat then blocks.
		cp.mu.Lock()
		time.Sleep(500 * time.Millisecond)
		entries, _ := os.ReadDir(history)
		for _, entry := range entries {
			info, _ := entry.Info()
			at := info.ModTime().Add(-24 * time.Hour)
			os.Chtimes(filepath.Join(history, entry.Name()), at, at)
		}
		cp.mu.Unlock()
		wait("challenge on the new generation", func() bool { return cp.challenges.Load() > full })
		sigterm()
	})
	if e != nil || strings.Contains(log, "node agent failed") {
		t.Fatalf("run: %v\n%s", e, log)
	}
	for _, want := range []string{
		"Qualification refused by control plane; not Ready, repeating the same request at the next heartbeat: qualification challenge refused by control plane (HTTP 409, control-plane qualification history full; see the operator guide, control-plane qualification history)",
		"Qualification history full; not Ready, repeating the archive at the next heartbeat: qualification history full: 1,024 archived attempts and none prunable yet (each under 24 h old or among the 16 newest); progress retained, the next heartbeat repeats the archive",
	} {
		if !strings.Contains(log, want) {
			t.Fatalf("log lacks %q\n%s", want, log)
		}
	}
	if strings.Contains(log, "qualification_history_full") {
		t.Fatal("control-plane text logged")
	}
	var archived struct {
		Reason   string `json:"reason"`
		Progress struct {
			Generation string `json:"generation"`
		} `json:"progress"`
	}
	raw, e := os.ReadFile(filepath.Join(history, strings.Trim(key, `"`)+".json"))
	if e != nil {
		t.Fatal("key-only progress not archived", e)
	}
	if e = json.Unmarshal(raw, &archived); e != nil || archived.Reason != "generation_changed" || archived.Progress.Generation != g1.SHA256 {
		t.Fatal("archive", archived.Reason, e)
	}
	entries, _ := os.ReadDir(history)
	if len(entries) != 1024-64+1 {
		t.Fatal("prune", len(entries))
	}
}
