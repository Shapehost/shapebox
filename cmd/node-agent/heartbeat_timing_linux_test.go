package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// Opt-in timing experiment. Exercise the real run loop and mTLS with a local
// test control plane. Only the helper operations use scripted durations.
func TestSerializedHeartbeatTiming(t *testing.T) {
	var delay time.Duration
	switch os.Getenv("SHAPEBOX_TEST_HEARTBEAT_TIMING") {
	case "28s":
		delay = 28 * time.Second
	case "40s":
		delay = 40 * time.Second
	default:
		t.Skip("opt in to real-time heartbeat timing")
	}
	g := renewalTestGeneration()
	cp := newRenewalAgentCP(t, g.SHA256)
	type beat struct {
		seq int64
		at  time.Time
	}
	beats := make(chan beat, 4)
	cp.mu.Lock()
	cp.currentAfterResult = true
	cp.beatObserved = func(seq int64) { beats <- beat{seq, time.Now()} }
	cp.mu.Unlock()
	var probes, smokes atomic.Int64
	var endSmoke, startProbe, endProbe time.Time
	original := overrideQualificationHelpers
	t.Cleanup(func() { overrideQualificationHelpers = original })
	overrideQualificationHelpers = func(c *nodeclient.Client) {
		c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
		c.SetQualificationHelpers(func(ctx context.Context, _ string) (hostruntime.GenerationObservation, error) {
			if probes.Add(1) == 2 {
				startProbe = time.Now()
				select {
				case <-ctx.Done():
					return hostruntime.GenerationObservation{}, ctx.Err()
				case <-time.After(delay):
				}
				endProbe = time.Now()
			}
			return g, nil
		}, func(ctx context.Context, _, id string) (hostruntime.Receipt, error) {
			smokes.Add(1)
			r := validRenewalReceipt(g, id)
			select {
			case <-ctx.Done():
				return hostruntime.Receipt{}, ctx.Err()
			case <-time.After(83 * time.Second):
			}
			endSmoke = time.Now()
			r.CompletedAt = endSmoke.UTC()
			raw, _ := json.Marshal(r)
			cp.mu.Lock()
			cp.acceptance = map[string]any{"challenge_id": id, "epoch": 1, "generation_sha256": g.SHA256, "receipt_sha256": fmt.Sprintf("%x", sha256.Sum256(raw)), "accepted_at": r.CompletedAt, "valid_until": r.CompletedAt.Add(15 * time.Minute), "scope": "linux_smoke_only", "ready": false}
			cp.mu.Unlock()
			return r, nil
		})
	}
	done := make(chan error, 1)
	go func() { done <- run([]string{"run", "--ensure-enrolled", "--config", cp.config}) }()
	var first, second time.Time
	for i := 1; i <= 2; i++ {
		select {
		case b := <-beats:
			if b.seq != int64(i) {
				t.Fatalf("expected sequence %d, received %d", i, b.seq)
			}
			t.Logf("received sequence=%d at %s", b.seq, b.at.UTC().Format(time.RFC3339Nano))
			if i == 1 {
				first = b.at
			} else {
				second = b.at
			}
		case err := <-done:
			t.Fatalf("agent stopped early: %v", err)
		case <-time.After(140 * time.Second):
			t.Fatal("timed out")
		}
	}
	time.Sleep(100 * time.Millisecond)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop")
	}
	raw, err := os.ReadFile(filepath.Join(cp.state, "identity.json"))
	if err != nil || !bytes.Contains(raw, []byte(`"accepted"`)) || cp.challenges.Load() != 1 || cp.results.Load() != 1 || probes.Load() != 2 || smokes.Load() != 1 {
		t.Fatal("expected one accepted smoke and two probes", err)
	}
	gap := second.Sub(first)
	t.Logf("smoke reply after %v, next probe started %v later, probe took %v, gap %v, freshness remaining %v", endSmoke.Sub(first), startProbe.Sub(endSmoke), endProbe.Sub(startProbe), gap, 2*time.Minute-gap)
	if endProbe.Sub(startProbe) < delay || endSmoke.Sub(first) < 83*time.Second {
		t.Fatal("scripted duration missed")
	}
}
