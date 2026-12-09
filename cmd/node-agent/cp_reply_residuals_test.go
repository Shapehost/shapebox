package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// runUntil starts `node-agent run` and waits for ready, failing if run
// returns first. It returns run's result channel and the stderr capture.
func runUntil(t *testing.T, args []string, ready func() bool) (chan error, func() string) {
	t.Helper()
	stop := captureStderr(t)
	done := make(chan error, 1)
	go func() { done <- run(args) }()
	deadline := time.Now().Add(20 * time.Second)
	for !ready() {
		select {
		case e := <-done:
			t.Fatalf("run returned: %v\n%s", e, stop())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("condition not reached\n%s", stop())
		}
		time.Sleep(5 * time.Millisecond)
	}
	return done, stop
}

// An oversize 200 heartbeat reply used to be the untyped bound error, so `run`
// exited 1, and every restart met the same reply until the start limit (after
// which the unit could not receive a revocation). Now it is the typed
// retryable reply: `run` logs it, repeats the heartbeat with bounded backoff,
// and a revocation still stops it with exit 77. An oversize 403 is still
// fatal and never read as a revocation.
func TestRunRepeatsHeartbeatAfterOversizedReply(t *testing.T) {
	t.Run("200", func(t *testing.T) {
		g := renewalTestGeneration()
		cp := newRenewalAgentCP(t, g.SHA256)
		setRenewalHelpers(t, g, func(id string) hostruntime.Receipt { return validRenewalReceipt(g, id) })
		cp.oversize = map[string]int{"/v1/nodes/heartbeat": 200}
		args := []string{"run", "--ensure-enrolled", "--config", cp.config}
		done, stop := runUntil(t, args, func() bool { return cp.heartbeats.Load() >= 2 })
		cp.mu.Lock()
		cp.revoked = true
		cp.mu.Unlock()
		var runErr error
		select {
		case runErr = <-done:
		case <-time.After(20 * time.Second):
			stop()
			t.Fatal("run did not stop")
		}
		log := stop()
		want := "Control-plane reply not read; repeating the same request: control-plane heartbeat reply over the response bound; not read, the same request is safe to repeat"
		if !strings.Contains(log, want) || !strings.Contains(log, "Control plane unavailable; retrying with bounded backoff") || strings.Contains(log, "node agent failed") || strings.Contains(log, strings.Repeat("x", 32)) {
			t.Fatalf("log:\n%s", log)
		}
		var out bytes.Buffer
		if !errors.Is(runErr, nodeclient.ErrNodeRevoked) || exitStatus(args, runErr, &out) != nodeclient.RevokedExitStatus {
			t.Fatalf("revocation: %v", runErr)
		}
		if _, e := os.Stat(filepath.Join(cp.state, "revoked.json")); e != nil {
			t.Fatal("no revocation marker", e)
		}
	})
	for _, status := range []int{401, 403} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			g := renewalTestGeneration()
			cp := newRenewalAgentCP(t, g.SHA256)
			setRenewalHelpers(t, g, func(id string) hostruntime.Receipt { return validRenewalReceipt(g, id) })
			cp.oversize = map[string]int{"/v1/nodes/heartbeat": status}
			args := []string{"run", "--ensure-enrolled", "--config", cp.config}
			stop := captureStderr(t)
			e := run(args)
			var out bytes.Buffer
			code := exitStatus(args, e, &out)
			stop()
			if code != 1 || errors.Is(e, nodeclient.ErrNodeRevoked) || out.String() != "node agent failed: response exceeds bound\n" {
				t.Fatalf("oversize %d: %v %d %q", status, e, code, out.String())
			}
			if _, e := os.Stat(filepath.Join(cp.state, "revoked.json")); !os.IsNotExist(e) {
				t.Fatal("oversize refusal recorded as revocation", e)
			}
		})
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// The host generation changes between the node's probe and the helper's start
// of the smoke, so the helper runs and journals a clean receipt for the new
// generation. That receipt used to be refused as unusable; the started
// attempt then waited as "unresolved qualification on previous generation" on
// every heartbeat and across restarts, and qualification-recover refused the
// same receipt, so the node stayed Validating for good. Now the attempt is
// archived as generation_changed with that receipt, `run` logs the typed
// line, and the next heartbeat qualifies afresh on the new generation; a
// revocation still stops it with exit 77.
func TestRunRequalifiesAfterGenerationChangeMidSmoke(t *testing.T) {
	g1 := renewalTestGeneration()
	g2 := renewalTestGeneration()
	g2.Generation.BootID = "11111111-89ab-cdef-0123-456789abcdef"
	raw, _ := json.Marshal(g2.Generation)
	g2.SHA256 = sha256Hex(raw)
	cp := newRenewalAgentCP(t, g1.SHA256)
	var mu sync.Mutex
	current := g1
	var ids []string
	var smokes atomic.Int64
	savedInterval, savedOverride := heartbeatInterval, overrideQualificationHelpers
	t.Cleanup(func() { heartbeatInterval, overrideQualificationHelpers = savedInterval, savedOverride })
	heartbeatInterval = 20 * time.Millisecond
	overrideQualificationHelpers = func(c *nodeclient.Client) {
		c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
		c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) {
			mu.Lock()
			defer mu.Unlock()
			return current, nil
		}, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
			smokes.Add(1)
			mu.Lock()
			ids = append(ids, id)
			// The generation changes as the helper starts: it journals
			// the operation under g2, and the node's next probe sees g2.
			current = g2
			mu.Unlock()
			cp.mu.Lock()
			now := time.Now().UTC()
			cp.challenge = map[string]any{"id": strings.Repeat("2", 32), "node_id": agentTestNode, "epoch": 2, "generation_sha256": g2.SHA256, "issued_at": now, "expires_at": now.Add(5 * time.Minute)}
			cp.mu.Unlock()
			return validRenewalReceipt(g2, id), nil
		})
		c.SetQualificationLookup(func(context.Context, string, string) (hostruntime.Receipt, bool, error) {
			t.Error("lookup: the smoke reply itself ends the attempt")
			return hostruntime.Receipt{}, false, errors.New("unexpected")
		})
	}
	args := []string{"run", "--ensure-enrolled", "--config", cp.config}
	done, stop := runUntil(t, args, func() bool { return smokes.Load() >= 2 && cp.heartbeats.Load() >= 3 })
	cp.mu.Lock()
	cp.revoked = true
	cp.mu.Unlock()
	var runErr error
	select {
	case runErr = <-done:
	case <-time.After(20 * time.Second):
		stop()
		t.Fatal("run did not stop")
	}
	log := stop()
	first := strings.Repeat("1", 32)
	want := "Qualification attempt abandoned after host generation change; not Ready, re-qualifying at the next heartbeat: qualification attempt " + first + " abandoned after a host generation change; archived as generation_changed, the next heartbeat qualifies afresh"
	if !strings.Contains(log, want) || strings.Contains(log, "node agent failed") || strings.Contains(log, "unresolved qualification on previous generation") || strings.Contains(log, "Qualification blocked") {
		t.Fatalf("log:\n%s", log)
	}
	var out bytes.Buffer
	if !errors.Is(runErr, nodeclient.ErrNodeRevoked) || exitStatus(args, runErr, &out) != nodeclient.RevokedExitStatus {
		t.Fatalf("revocation: %v", runErr)
	}
	mu.Lock()
	if len(ids) < 2 || ids[0] != first || ids[1] != strings.Repeat("2", 32) {
		t.Fatal("not re-qualified with a fresh challenge", ids)
	}
	mu.Unlock()
	entries, e := os.ReadDir(filepath.Join(cp.state, "qualification-history"))
	if e != nil || len(entries) != 1 {
		t.Fatal("history", e, len(entries))
	}
	b, e := os.ReadFile(filepath.Join(cp.state, "qualification-history", entries[0].Name()))
	if e != nil {
		t.Fatal(e)
	}
	var archived struct {
		Reason   string `json:"reason"`
		Progress struct {
			Generation string           `json:"generation"`
			Started    bool             `json:"started"`
			Receipt    *json.RawMessage `json:"receipt"`
		} `json:"progress"`
		Other *hostruntime.Receipt `json:"other_generation_receipt"`
	}
	if json.Unmarshal(b, &archived) != nil || archived.Reason != "generation_changed" || archived.Progress.Generation != g1.SHA256 || !archived.Progress.Started || archived.Progress.Receipt != nil || archived.Other == nil || archived.Other.OperationID != first || archived.Other.GenerationSHA256 != g2.SHA256 {
		t.Fatalf("archive: %s", b)
	}
	if cp.results.Load() < 1 || cp.retires.Load() != 0 {
		t.Fatal("abandoned attempt submitted or retired", cp.results.Load(), cp.retires.Load())
	}
}
