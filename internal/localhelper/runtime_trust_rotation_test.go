package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

func rotationSigner(t *testing.T) *executiongrant.Signer {
	t.Helper()
	p, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := executiongrant.NewSigner(p)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

// M7-02 execution-key rotation, helper half: with the next key staged as
// current and the active key retired, the CP can cut over without a helper
// restart. A retired key verifies only its own grants within their original
// window; anything else stays refused.
func TestRuntimeTrustRetiredKeyCutOverWithoutRestart(t *testing.T) {
	old, next, foreign := rotationSigner(t), rotationSigner(t), rotationSigner(t)
	g := runtimeObservation()
	a, _ := json.Marshal(g.Generation.Artifacts)
	c := machines.Command{Version: 1, Action: "machine.create", MachineID: strings.Repeat("1", 32), OperationID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), NodeID: "node-a", NodeGeneration: g.SHA256, Epoch: 1, Generation: 1, Template: machines.TemplateSpec{Name: "baseline", Pool: "lab", ArtifactPolicyID: strings.Repeat("5", 32), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: a, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
	start := func(trust RuntimeTrust, grant executiongrant.Grant) (int, int) {
		f := &runtimeFake{}
		h := runtimeHandler{manager: f, trust: trust, generation: func(context.Context) (hostruntime.GenerationObservation, error) { return g, nil }}
		body, _ := json.Marshal(RuntimeStartRequest{Command: c, Grant: grant})
		r := httptest.NewRequest("POST", "/v1/linux-runtime/start", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, f.starts
	}
	sign := func(s *executiongrant.Signer, at time.Time) executiongrant.Grant {
		grant, e := s.Sign(c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, at)
		if e != nil {
			t.Fatal(e)
		}
		return grant
	}
	staged := RuntimeTrust{NodeID: "node-a", PublicKey: next.PublicKey(), RetiredPublicKeys: []string{old.PublicKey()}}
	if e := validRuntimeTrustKeys(staged); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	// Before the CP rotates it still signs with the old key; after it rotates
	// it signs with the next key. The same helper accepts both.
	for name, grant := range map[string]executiongrant.Grant{"before_cp_rotation": sign(old, now), "after_cp_rotation": sign(next, now)} {
		if code, starts := start(staged, grant); code != 200 || starts != 1 {
			t.Fatal(name, "refused across cut-over", code, starts)
		}
	}
	// A retired key never outlives its grant's original validity.
	if code, starts := start(staged, sign(old, now.Add(-2*time.Minute))); code == 200 || starts != 0 {
		t.Fatal("expired retired-key grant accepted", code)
	}
	// An unlisted key, or a grant that names the retired key but carries
	// another key's signature, is refused before the manager.
	if code, starts := start(staged, sign(foreign, now)); code == 200 || starts != 0 {
		t.Fatal("unlisted key accepted", code)
	}
	forged := sign(foreign, now)
	forged.Payload.KeyID = executiongrant.KeyIDFor(old.PublicKey())
	if code, starts := start(staged, forged); code == 200 || starts != 0 {
		t.Fatal("grant naming a retired key accepted with a foreign signature", code)
	}
	// Once the retired key is removed from trust, its grants fail closed.
	if code, starts := start(RuntimeTrust{NodeID: "node-a", PublicKey: next.PublicKey()}, sign(old, now)); code == 200 || starts != 0 {
		t.Fatal("removed retired key still accepted", code)
	}
	if staged.verifierFor(sign(foreign, now)) != next.PublicKey() || staged.verifierFor(sign(old, now)) != old.PublicKey() || staged.verifierFor(executiongrant.Grant{}) != next.PublicKey() {
		t.Fatal("verifier selection")
	}
}

func TestRuntimeTrustRetiredKeyBounds(t *testing.T) {
	keys := []string{rotationSigner(t).PublicKey(), rotationSigner(t).PublicKey(), rotationSigner(t).PublicKey(), rotationSigner(t).PublicKey(), rotationSigner(t).PublicKey(), rotationSigner(t).PublicKey()}
	current := keys[0]
	for _, retired := range [][]string{nil, keys[1:2], keys[1:5]} {
		if e := validRuntimeTrustKeys(RuntimeTrust{NodeID: "n", PublicKey: current, RetiredPublicKeys: retired}); e != nil {
			t.Fatal("bounded retired keys refused", len(retired), e)
		}
	}
	for name, retired := range map[string][]string{"five": keys[1:6], "duplicate": {keys[1], keys[1]}, "current": {current}, "padded": {keys[1] + "="}, "empty": {""}} {
		if validRuntimeTrustKeys(RuntimeTrust{NodeID: "n", PublicKey: current, RetiredPublicKeys: retired}) == nil {
			t.Fatal("invalid retired keys accepted", name)
		}
	}
	if validRuntimeTrustKeys(RuntimeTrust{NodeID: "n", PublicKey: "not-a-key"}) == nil {
		t.Fatal("invalid current key accepted")
	}
	if executiongrant.KeyIDFor("not-a-key") != "" || executiongrant.KeyIDFor(current) == "" {
		t.Fatal("key id derivation")
	}
}

type keyedEvidenceFake struct {
	persistentRuntime
	accept string
	keys   []string
	e      hostruntime.CheckpointTransitionEvidence
}

func (f *keyedEvidenceFake) AssembleTransitionEvidence(_ context.Context, _ hostruntime.TransitionEvidenceRequest, key string, _ hostruntime.PolicyObserver) (hostruntime.CheckpointTransitionEvidence, error) {
	f.keys = append(f.keys, key)
	if key != f.accept {
		return hostruntime.CheckpointTransitionEvidence{}, hostruntime.ErrRecoveryRequired
	}
	return f.e, nil
}

// Read-only evidence assembly has no request grant naming an issuer, so it
// accepts retained acceptances under any trusted key, current key first.
func TestTransitionEvidenceAcceptsRetainedRecordsUnderRetiredKey(t *testing.T) {
	collect, _ := transitiontest.Collect()
	c := collect.Resume.Command
	q := hostruntime.TransitionEvidenceRequest{Version: 1, NodeID: c.Evidence.NodeID, Manifest: c.Manifest, PriorOwnership: c.PriorOwnership, Policy: c.Policy, SourceChallengeID: strings.Repeat("a", 32), TargetChallengeID: strings.Repeat("b", 32)}
	current, retired, unknown := rotationSigner(t).PublicKey(), rotationSigner(t).PublicKey(), rotationSigner(t).PublicKey()
	for name, accept := range map[string]string{"retired": retired, "unknown": unknown} {
		manager := &keyedEvidenceFake{accept: accept, e: c.Evidence}
		h := &runtimeHandler{manager: manager, trust: RuntimeTrust{NodeID: q.NodeID, PublicKey: current, RetiredPublicKeys: []string{retired}}, transitionPolicy: func(context.Context, string) (string, error) { return "", nil }}
		raw, _ := json.Marshal(q)
		request := httptest.NewRequest("POST", transitionEvidencePath, bytes.NewReader(raw))
		request.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request)
		if len(manager.keys) == 0 || manager.keys[0] != current {
			t.Fatal(name, "current key not tried first", manager.keys)
		}
		if name == "retired" && (w.Code != 200 || len(manager.keys) != 2) {
			t.Fatal("retired-key evidence refused", w.Code, manager.keys)
		}
		if name == "unknown" && (w.Code == 200 || len(manager.keys) != 2) {
			t.Fatal("evidence accepted under an untrusted key", w.Code, manager.keys)
		}
	}
}
