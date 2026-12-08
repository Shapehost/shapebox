package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/allowretryfixture"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// runUntilRevoked runs one whole `node-agent run` until the control plane has
// answered more heartbeats, then revokes the node; the run must stop with
// exit 77 and revoked.json. It returns the run's log.
func runUntilRevoked(t *testing.T, cp *renewalAgentCP, heartbeats int64) string {
	t.Helper()
	args := []string{"run", "--ensure-enrolled", "--config", cp.config}
	stop := captureStderr(t)
	done := make(chan error, 1)
	go func() { done <- run(args) }()
	deadline := time.Now().Add(20 * time.Second)
	for cp.heartbeats.Load() < heartbeats {
		select {
		case e := <-done:
			t.Fatalf("run returned: %v\n%s", e, stop())
		default:
		}
		if time.Now().After(deadline) {
			stop()
			t.Fatal("no heartbeats")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cp.mu.Lock()
	cp.revoked = true
	cp.mu.Unlock()
	var runErr error
	select {
	case runErr = <-done:
	case <-time.After(20 * time.Second):
		stop()
		t.Fatal("run did not stop on revocation")
	}
	log := stop()
	var out bytes.Buffer
	if !errors.Is(runErr, nodeclient.ErrNodeRevoked) || exitStatus(args, runErr, &out) != nodeclient.RevokedExitStatus || strings.Contains(log, "node agent failed") {
		t.Fatalf("revocation: %v\n%s", runErr, log)
	}
	if _, e := os.Stat(filepath.Join(cp.state, "revoked.json")); e != nil {
		t.Fatal("no revocation marker", e)
	}
	return log
}

// T25 and T24: a renewal whose smoke retried dns-allow is accepted, the
// agent logs it once, keeps heartbeating without another smoke or result,
// retains the record in identity.json, and a revocation still stops it with
// exit 77.
func TestRunAcceptsRetriedRenewalReceipt(t *testing.T) {
	g := renewalTestGeneration()
	cp := newRenewalAgentCP(t, g.SHA256)
	cp.currentAfterResult = true
	smokes := setRenewalHelpers(t, g, func(id string) hostruntime.Receipt {
		r := validRenewalReceipt(g, id)
		allowretryfixture.Add(&r, "dns-allow")
		raw, _ := json.Marshal(r)
		sum := sha256.Sum256(raw)
		now := time.Now().UTC()
		cp.mu.Lock()
		cp.acceptance = map[string]any{"challenge_id": id, "epoch": 1, "generation_sha256": g.SHA256, "receipt_sha256": hex.EncodeToString(sum[:]), "accepted_at": now, "valid_until": now.Add(15 * time.Minute), "scope": "linux_smoke_only", "ready": false}
		cp.mu.Unlock()
		return r
	})
	log := runUntilRevoked(t, cp, 6)
	line := "Qualification accepted after allow-probe retry: stage=dns-allow first_exit=1 first_timed_out=false"
	if strings.Count(log, line) != 1 {
		t.Fatalf("accept line:\n%s", log)
	}
	if smokes.Load() != 1 || cp.challenges.Load() != 1 || cp.results.Load() != 1 {
		t.Fatal("qualification work repeated", smokes.Load(), cp.challenges.Load(), cp.results.Load())
	}
	raw, e := os.ReadFile(filepath.Join(cp.state, "identity.json"))
	if e != nil || !bytes.Contains(raw, []byte(`"allow_retry":{"stage":"dns-allow"`)) || !bytes.Contains(raw, []byte(`"accepted"`)) {
		t.Fatal("retried receipt or acceptance not retained", e)
	}
}

// T26: a retried receipt whose record breaks the consistency rule is a clean
// failed receipt (#596): retained, never submitted, and the agent keeps
// heartbeating until explicit recovery.
func TestRunRetainsInconsistentRetriedReceiptAsFailed(t *testing.T) {
	g := renewalTestGeneration()
	cp := newRenewalAgentCP(t, g.SHA256)
	smokes := setRenewalHelpers(t, g, func(id string) hostruntime.Receipt {
		r := validRenewalReceipt(g, id)
		allowretryfixture.Malformed(&r)
		return r
	})
	log := runUntilRevoked(t, cp, 4)
	if !strings.Contains(log, "Qualification awaiting explicit recovery (node-agent qualification-recover): qualification smoke failed; retained receipt requires recovery") || strings.Contains(log, "Qualification accepted after allow-probe retry") {
		t.Fatalf("log:\n%s", log)
	}
	if smokes.Load() != 1 || cp.results.Load() != 0 {
		t.Fatal("inconsistent receipt submitted or rerun", smokes.Load(), cp.results.Load())
	}
	raw, e := os.ReadFile(filepath.Join(cp.state, "identity.json"))
	if e != nil || !bytes.Contains(raw, []byte(`"allow_retry"`)) {
		t.Fatal("failed retried receipt not retained", e)
	}
}

// The counter's series are a closed enumeration and start at zero.
func TestNodeMetricsAllowRetries(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	out := nodeScrape(t, m)
	for _, stage := range allowRetryStages {
		for _, result := range allowRetryResults {
			if !strings.Contains(out, `agents_cloud_node_qualification_allow_retries_total{stage="`+stage+`",result="`+result+`"} 0`) {
				t.Fatalf("missing series %s %s:\n%s", stage, result, out)
			}
		}
	}
	m.allowRetry(nodeclient.QualificationAllowRetry{Stage: "dns-allow", Result: "accepted"})
	m.allowRetry(nodeclient.QualificationAllowRetry{Stage: "private-deny\n", Result: "failed"})
	m.allowRetry(nodeclient.QualificationAllowRetry{Stage: "http-allow", Result: "unexpected"})
	var nilMetrics *nodeMetrics
	nilMetrics.allowRetry(nodeclient.QualificationAllowRetry{Stage: "dns-allow", Result: "accepted"})
	out = nodeScrape(t, m)
	if !strings.Contains(out, `agents_cloud_node_qualification_allow_retries_total{stage="dns-allow",result="accepted"} 1`) || !strings.Contains(out, `agents_cloud_node_qualification_allow_retries_total{stage="invalid",result="failed"} 1`) || strings.Contains(out, "private-deny") || strings.Contains(out, "unexpected") {
		t.Fatalf("exposition:\n%s", out)
	}
}
