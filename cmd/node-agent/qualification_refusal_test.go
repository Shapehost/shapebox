package main

import (
	"bytes"
	"context"
	"errors"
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

// validRenewalReceipt is valid qualification evidence for generation g.
func validRenewalReceipt(g hostruntime.GenerationObservation, id string) hostruntime.Receipt {
	now := time.Now().UTC()
	return hostruntime.Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: id, ProfileSHA256: g.Generation.ProfileSHA256, HostGeneration: &g.Generation, GenerationSHA256: g.SHA256, StartedAt: now, CompletedAt: now.Add(time.Millisecond), Success: true, Evidence: hostruntime.Evidence{Storage: &hostruntime.StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true}, GuestReady: true, GuestBootID: g.Generation.BootID, BlockProbeVerified: true, CleanupVerified: true, VMState: "Running", RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}, Network: &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "ipv6_drops": 1}}}}
}

// uncleanRenewalReceipt is the lab02 failed receipt with cleanup NOT verified.
func uncleanRenewalReceipt(g hostruntime.GenerationObservation, id string) hostruntime.Receipt {
	now := time.Now().UTC()
	return hostruntime.Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: id, ProfileSHA256: g.Generation.ProfileSHA256, HostGeneration: &g.Generation, GenerationSHA256: g.SHA256, StartedAt: now, CompletedAt: now.Add(10 * time.Second), Success: false, ErrorCode: "smoke_failed", Evidence: hostruntime.Evidence{GuestReady: true, GuestBootID: "1d0a4788-b6d1-4ef3-87ad-c724b4a4c0c1", VMState: "Running", CleanupVerified: false, Network: &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", FailedStage: "dns-allow"}}}
}

// runTwoStartsUntilRevoked drives whole `node-agent run` calls the way systemd
// would: start 1 runs until 3 more heartbeats and is stopped with SIGTERM;
// a one-shot heartbeat then names the reason and exits 1; start 2 (the restart
// that used to exit at once) runs until 3 more heartbeats, and a revocation
// must stop it with exit 77 and revoked.json. Each start's log must carry want
// and no `node agent failed`. afterStart1 runs between the starts.
func runTwoStartsUntilRevoked(t *testing.T, cp *renewalAgentCP, want string, afterStart1 func()) {
	t.Helper()
	args := []string{"run", "--ensure-enrolled", "--config", cp.config}
	for start := 1; start <= 2; start++ {
		stop := captureStderr(t)
		done := make(chan error, 1)
		base := cp.heartbeats.Load()
		go func() { done <- run(args) }()
		deadline := time.Now().Add(20 * time.Second)
		for cp.heartbeats.Load() < base+3 {
			select {
			case e := <-done:
				t.Fatalf("start %d: run returned: %v\n%s", start, e, stop())
			default:
			}
			if time.Now().After(deadline) {
				stop()
				t.Fatal("no heartbeats", start)
			}
			time.Sleep(5 * time.Millisecond)
		}
		if start == 2 {
			cp.mu.Lock()
			cp.revoked = true
			cp.mu.Unlock()
		} else if e := syscall.Kill(os.Getpid(), syscall.SIGTERM); e != nil {
			t.Fatal(e)
		}
		var runErr error
		select {
		case runErr = <-done:
		case <-time.After(20 * time.Second):
			stop()
			t.Fatal("run did not stop", start)
		}
		log := stop()
		if !strings.Contains(log, want) || strings.Contains(log, "node agent failed") {
			t.Fatalf("start %d log:\n%s", start, log)
		}
		if start == 2 {
			var out bytes.Buffer
			if !errors.Is(runErr, nodeclient.ErrNodeRevoked) || exitStatus(args, runErr, &out) != nodeclient.RevokedExitStatus {
				t.Fatalf("revocation: %v\n%s", runErr, log)
			}
			continue
		}
		if runErr != nil {
			t.Fatal("stop result", runErr)
		}
		stop = captureStderr(t)
		oneShot := []string{"heartbeat", "--config", cp.config}
		e := run(oneShot)
		var out bytes.Buffer
		code := exitStatus(oneShot, e, &out)
		log = stop()
		if !nodeclient.HeartbeatAccepted(e) || code != 1 || !strings.Contains(log, want) {
			t.Fatalf("one-shot heartbeat: %v %d\n%s%s", e, code, log, out.String())
		}
		if afterStart1 != nil {
			afterStart1()
		}
	}
	if _, e := os.Stat(filepath.Join(cp.state, "revoked.json")); e != nil {
		t.Fatal("no revocation marker", e)
	}
}

func setRenewalHelpers(t *testing.T, g hostruntime.GenerationObservation, smoke func(id string) hostruntime.Receipt) *atomic.Int64 {
	t.Helper()
	var smokes atomic.Int64
	savedInterval, savedOverride := heartbeatInterval, overrideQualificationHelpers
	t.Cleanup(func() { heartbeatInterval, overrideQualificationHelpers = savedInterval, savedOverride })
	heartbeatInterval = 20 * time.Millisecond
	overrideQualificationHelpers = func(c *nodeclient.Client) {
		c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
		c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) { return g, nil }, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
			smokes.Add(1)
			return smoke(id), nil
		})
	}
	return &smokes
}

// H2, result stage: the control plane refuses (409) the result of a valid
// smoke. `run` used to exit 1 on it, and each restart re-posted the same
// retained receipt and exited again until the start limit. Now it keeps
// heartbeating, re-posts the same receipt (never a new smoke), and a
// revocation still stops it.
func TestRunKeepsHeartbeatingWhenQualificationResultRefused(t *testing.T) {
	g := renewalTestGeneration()
	cp := newRenewalAgentCP(t, g.SHA256)
	smokes := setRenewalHelpers(t, g, func(id string) hostruntime.Receipt { return validRenewalReceipt(g, id) })
	runTwoStartsUntilRevoked(t, cp, "Qualification refused by control plane; not Ready, repeating the same request at the next heartbeat: qualification result refused by control plane (HTTP 409)", nil)
	// At least 2 iterations per start plus the one-shot heartbeat reach the
	// request (a third may race with the stop), so it is counted at least 5
	// times.
	if smokes.Load() != 1 || cp.challenges.Load() != 1 || cp.results.Load() < 5 {
		t.Fatal("refused result reran or was not repeated", smokes.Load(), cp.challenges.Load(), cp.results.Load())
	}
}

// H2, challenge stage: nothing runs without a challenge; the same request is
// repeated at each heartbeat and across the restart.
func TestRunKeepsHeartbeatingWhenQualificationChallengeRefused(t *testing.T) {
	g := renewalTestGeneration()
	cp := newRenewalAgentCP(t, g.SHA256)
	cp.refuseChallenge = 409
	smokes := setRenewalHelpers(t, g, func(id string) hostruntime.Receipt {
		t.Error("smoke without a challenge")
		return hostruntime.Receipt{}
	})
	runTwoStartsUntilRevoked(t, cp, "Qualification refused by control plane; not Ready, repeating the same request at the next heartbeat: qualification challenge refused by control plane (HTTP 409)", nil)
	if smokes.Load() != 0 || cp.challenges.Load() < 5 || cp.results.Load() != 0 {
		t.Fatal("unexpected qualification work", smokes.Load(), cp.challenges.Load(), cp.results.Load())
	}
}

// H3: a smoke reply without verified cleanup. It used to be installed in
// memory before validation refused it, making `run` exit at once and on every
// restart. Now it is never retained, the agent stays up with the node not
// Ready, the helper is asked once per process (the restart's lost-reply
// resume), and a revocation still stops it.
func TestRunKeepsHeartbeatingWithUnverifiedCleanupReceipt(t *testing.T) {
	g := renewalTestGeneration()
	cp := newRenewalAgentCP(t, g.SHA256)
	smokes := setRenewalHelpers(t, g, func(id string) hostruntime.Receipt { return uncleanRenewalReceipt(g, id) })
	want := "Qualification blocked; not Ready, no further smoke for this challenge: qualification smoke receipt for operation " + strings.Repeat("1", 32) + " not retained: cleanup unverified; host inspection required"
	runTwoStartsUntilRevoked(t, cp, want, func() {
		// Start 1 and the one-shot heartbeat each asked the helper once.
		if smokes.Load() != 2 {
			t.Error("smoke repeated within a process", smokes.Load())
		}
	})
	if smokes.Load() != 3 || cp.challenges.Load() != 1 || cp.results.Load() != 0 {
		t.Fatal("unverified receipt rerun or submitted", smokes.Load(), cp.challenges.Load(), cp.results.Load())
	}
}

// A malformed challenge reply (here one naming another node). It used to be
// installed in memory before validation refused it, so `run` exited at once,
// a later save could persist it (Open then failed on every start), and each
// restart received the same reply for the same key. Now it is never retained:
// the agent stays up with the node not Ready, repeats the same request at
// each heartbeat and across the restart, runs no smoke, and a revocation
// still stops it.
func TestRunKeepsHeartbeatingWithMalformedQualificationChallenge(t *testing.T) {
	g := renewalTestGeneration()
	cp := newRenewalAgentCP(t, g.SHA256)
	now := time.Now().UTC()
	cp.challenge = map[string]any{"id": strings.Repeat("1", 32), "node_id": strings.Repeat("f", 32), "epoch": 1, "generation_sha256": g.SHA256, "issued_at": now, "expires_at": now.Add(5 * time.Minute)}
	smokes := setRenewalHelpers(t, g, func(id string) hostruntime.Receipt {
		t.Error("smoke without a retained challenge")
		return hostruntime.Receipt{}
	})
	want := "Qualification challenge malformed; not Ready, repeating the same request at the next heartbeat: qualification challenge from control plane not retained: names another node"
	runTwoStartsUntilRevoked(t, cp, want, nil)
	if smokes.Load() != 0 || cp.challenges.Load() < 5 || cp.results.Load() != 0 {
		t.Fatal("unexpected qualification work", smokes.Load(), cp.challenges.Load(), cp.results.Load())
	}
	raw, e := os.ReadFile(filepath.Join(cp.state, "identity.json"))
	if e != nil || bytes.Contains(raw, []byte(`"challenge"`)) {
		t.Fatal("malformed challenge persisted", e)
	}
}

// A malformed acceptance (here one naming another receipt). The commit
// backstop already kept it out of memory and state, but the heartbeat
// returned the bare validation error, so `run` exited at once and each
// restart re-sent the retained receipt and met the same reply. Now it is
// never retained and the agent stays up with the node not Ready: the same
// receipt is re-sent at each heartbeat and across the restart, the smoke
// runs once, and a revocation still stops it.
func TestRunKeepsHeartbeatingWithMalformedQualificationAcceptance(t *testing.T) {
	g := renewalTestGeneration()
	cp := newRenewalAgentCP(t, g.SHA256)
	id := strings.Repeat("1", 32)
	now := time.Now().UTC()
	cp.acceptance = map[string]any{"challenge_id": id, "epoch": 1, "generation_sha256": g.SHA256, "receipt_sha256": strings.Repeat("0", 64), "accepted_at": now, "valid_until": now.Add(15 * time.Minute), "scope": "linux_smoke_only", "ready": false}
	smokes := setRenewalHelpers(t, g, func(id string) hostruntime.Receipt { return validRenewalReceipt(g, id) })
	want := "Qualification acceptance malformed; not Ready, re-sending the same receipt at the next heartbeat: qualification acceptance of challenge " + id + " from control plane not retained: names another receipt"
	runTwoStartsUntilRevoked(t, cp, want, nil)
	if smokes.Load() != 1 || cp.challenges.Load() != 1 || cp.results.Load() < 5 {
		t.Fatal("receipt not re-sent, or qualification work reran", smokes.Load(), cp.challenges.Load(), cp.results.Load())
	}
	raw, e := os.ReadFile(filepath.Join(cp.state, "identity.json"))
	if e != nil || bytes.Contains(raw, []byte(`"accepted"`)) || !bytes.Contains(raw, []byte(`"receipt"`)) {
		t.Fatal("malformed acceptance persisted, or receipt not retained", e)
	}
}
