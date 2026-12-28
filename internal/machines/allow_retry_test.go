package machines

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/shapehost/shapebox/internal/allowretryfixture"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// jsonbForm re-encodes raw as PostgreSQL's jsonb returns it: keys reordered
// and whitespace normalized. Go's sorted-key marshal is one such form.
func jsonbForm(t *testing.T, raw []byte) []byte {
	t.Helper()
	// jsonb numbers are arbitrary-precision numerics: keep them exact.
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if e := d.Decode(&v); e != nil {
		t.Fatal(e)
	}
	out, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return out
}

// T34 (restart half) and T23: the restart path re-reads a retried receipt
// from its jsonb form, and the digest of its canonical marshal still equals
// receipt_sha256; the largest record stays under the 64 KiB re-read bound.
func TestRestartPathRereadsRetriedReceipt(t *testing.T) {
	for name, add := range map[string]func(*hostruntime.Receipt){
		"retried": func(r *hostruntime.Receipt) { allowretryfixture.Add(r, "http-allow") },
		"largest": allowretryfixture.Largest,
	} {
		r := restartReceiptFixture(t)
		add(&r)
		raw, digest := sealRestartReceipt(t, &r)
		if !r.ValidQualificationEvidence() {
			t.Fatal(name, "fixture")
		}
		stored := jsonbForm(t, raw)
		if len(stored) >= 65536 {
			t.Fatal(name, "over the restart bound", len(stored))
		}
		g, e := restartQualificationGeneration(stored, digest, r.GenerationSHA256, r.OperationID)
		if e != nil || g.HelperSHA256 != r.HostGeneration.HelperSHA256 {
			t.Fatal(name, e)
		}
	}
	r := restartReceiptFixture(t)
	allowretryfixture.Malformed(&r)
	raw, digest := sealRestartReceipt(t, &r)
	if _, e := restartQualificationGeneration(jsonbForm(t, raw), digest, r.GenerationSHA256, r.OperationID); e == nil {
		t.Fatal("restart path accepted a malformed retry record")
	}
}

// The checkpoint capacity checks: the node's qualification evidence may
// carry a consistent retry record; a running session's evidence may not.
func TestCheckpointRebindProofAllowRetryScope(t *testing.T) {
	r := restartReceiptFixture(t)
	r.Evidence.NetworkRebind = true
	r.Evidence.Network.Counters["inter_vm_drops"], r.Evidence.Network.Counters["mac_spoof_ipv4_drops"] = 1, 1
	shape := r.HostGeneration.EffectiveRuntimeProfile()
	plain, _ := json.Marshal(r.Evidence)
	if !qualificationRebindProof(plain, shape) || !sessionRebindProof(plain, shape) {
		t.Fatal("fixture")
	}
	limits := shape.EffectiveNetworkLimits()
	limits.MaxConnections++
	r.Evidence.Network.Limits = &limits
	wrong, _ := json.Marshal(r.Evidence)
	if qualificationRebindProof(wrong, shape) || sessionRebindProof(wrong, shape) {
		t.Fatal("mismatched connection limit accepted")
	}
	r.Evidence.Network.Limits = nil
	allowretryfixture.Add(&r, "dns-allow")
	retried, _ := json.Marshal(r.Evidence)
	if !qualificationRebindProof(jsonbForm(t, retried), shape) {
		t.Fatal("qualified node with a retried receipt lost checkpoint capacity")
	}
	if sessionRebindProof(jsonbForm(t, retried), shape) {
		t.Fatal("session evidence with a retry record accepted")
	}
	allowretryfixture.Malformed(&r)
	malformed, _ := json.Marshal(r.Evidence)
	if qualificationRebindProof(malformed, shape) {
		t.Fatal("malformed retry record accepted")
	}
}
