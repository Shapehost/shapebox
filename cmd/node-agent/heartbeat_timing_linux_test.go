package main

import (
	"bytes"
	"context"
	"crypto/sha256"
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

// Opt-in timing experiment. Exercise the real run loop and mTLS with a local
// test control plane. Only the helper operations use scripted durations.
func TestSerializedHeartbeatTiming(t *testing.T) {
	var delay, beforeReceipt, preflightDelay time.Duration
	measuredSeq := int64(1)
	switch os.Getenv("SHAPEBOX_TEST_HEARTBEAT_TIMING") {
	case "28s":
		delay = 28 * time.Second
	case "preflight":
		// Isolate the preflight cost relative to the 28s control. Even with
		// both probes within their budgets the combined interval exceeds 2m.
		preflightDelay, delay = 9*time.Second, 28*time.Second
	case "40s":
		delay = 40 * time.Second
	case "renewal":
		// The fourth Paris run measured ~83s *inside* the receipt. RunWithPolicy
		// validates both source disks before journal.run creates its intent.
		// Assume 29s for that work and 20s for the next paired generation GET.
		// These are illustrative delays, not per-request observations. Preflight
		// is immediate and there is no lifecycle reconciliation or real helper.
		beforeReceipt, delay = 29*time.Second, 20*time.Second
		measuredSeq = 2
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
	cp.beatObserved = func(seq int64) {
		now := time.Now()
		if measuredSeq == 2 && seq == 2 {
			// The server holds cp.mu. Issue a separate challenge for renewal.
			cp.challenge = map[string]any{"id": strings.Repeat("2", 32), "node_id": agentTestNode, "epoch": 1, "generation_sha256": g.SHA256, "issued_at": now.UTC(), "expires_at": now.UTC().Add(5 * time.Minute)}
		}
		beats <- beat{seq, now}
	}
	cp.mu.Unlock()
	var preflights, probes, smokes atomic.Int64
	var startPreflight, endPreflight time.Time
	var startSmoke, startReceipt, endSmoke, startProbe, endProbe time.Time
	original := overrideQualificationHelpers
	t.Cleanup(func() { overrideQualificationHelpers = original })
	overrideQualificationHelpers = func(c *nodeclient.Client) {
		c.SetHelperProbe(func(ctx context.Context, _ string) (string, error) {
			if preflights.Add(1) == measuredSeq+1 {
				startPreflight = time.Now()
				if preflightDelay > 0 {
					select {
					case <-ctx.Done():
						return "", ctx.Err()
					case <-time.After(preflightDelay):
					}
				}
				endPreflight = time.Now()
			}
			return "PreflightPassed", nil
		})
		c.SetQualificationHelpers(func(ctx context.Context, _ string) (hostruntime.GenerationObservation, error) {
			if probes.Add(1) == measuredSeq+1 {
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
			attempt := smokes.Add(1)
			validity := 15 * time.Minute
			var r hostruntime.Receipt
			if attempt == measuredSeq {
				startSmoke = time.Now()
				if beforeReceipt > 0 {
					select {
					case <-ctx.Done():
						return hostruntime.Receipt{}, ctx.Err()
					case <-time.After(beforeReceipt):
					}
				}
				startReceipt = time.Now()
				r = validRenewalReceipt(g, id)
				select {
				case <-ctx.Done():
					return hostruntime.Receipt{}, ctx.Err()
				case <-time.After(83 * time.Second):
				}
				endSmoke = time.Now()
				r.CompletedAt = endSmoke.UTC()
			} else {
				// Shorten the first acceptance so the normal 30s heartbeat
				// reaches the one-minute renewal lead while still current.
				validity = 75 * time.Second
				r = validRenewalReceipt(g, id)
			}
			raw, _ := json.Marshal(r)
			cp.mu.Lock()
			cp.acceptance = map[string]any{"challenge_id": id, "epoch": 1, "generation_sha256": g.SHA256, "receipt_sha256": fmt.Sprintf("%x", sha256.Sum256(raw)), "accepted_at": r.CompletedAt, "valid_until": r.CompletedAt.Add(validity), "scope": "linux_smoke_only", "ready": false}
			cp.mu.Unlock()
			return r, nil
		})
	}
	done := make(chan error, 1)
	go func() { done <- run([]string{"run", "--ensure-enrolled", "--config", cp.config}) }()
	var first, second time.Time
	for i := int64(1); i <= measuredSeq+1; i++ {
		select {
		case b := <-beats:
			if b.seq != i {
				t.Fatalf("expected sequence %d, received %d", i, b.seq)
			}
			t.Logf("received sequence=%d at %s", b.seq, b.at.UTC().Format(time.RFC3339Nano))
			if i == measuredSeq {
				first = b.at
			} else if i == measuredSeq+1 {
				second = b.at
			}
		case err := <-done:
			t.Fatalf("agent stopped early: %v", err)
		case <-time.After(155 * time.Second):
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
	if err != nil || !bytes.Contains(raw, []byte(`"accepted"`)) || cp.challenges.Load() != measuredSeq || cp.results.Load() != measuredSeq || preflights.Load() != measuredSeq+1 || probes.Load() != measuredSeq+1 || smokes.Load() != measuredSeq {
		t.Fatal("unexpected acceptance, challenge, result or probe count", err)
	}
	gap := second.Sub(first)
	t.Logf("smoke reply after %v, preflight started %v later and took %v, generation took %v, gap %v, freshness remaining %v", endSmoke.Sub(first), startPreflight.Sub(endSmoke), endPreflight.Sub(startPreflight), endProbe.Sub(startProbe), gap, 2*time.Minute-gap)
	if startPreflight.Before(endSmoke) || endPreflight.Sub(startPreflight) < preflightDelay || startProbe.Before(endPreflight) {
		t.Fatal("preflight timing or ordering changed")
	}
	t.Logf("helper before receipt %v, receipt interval %v", startReceipt.Sub(startSmoke), endSmoke.Sub(startReceipt))
	if endProbe.Sub(startProbe) < delay || startReceipt.Sub(startSmoke) < beforeReceipt || endSmoke.Sub(startReceipt) < 83*time.Second || startSmoke.Before(first) || second.Before(endProbe) {
		t.Fatal("scripted duration missed")
	}
}
