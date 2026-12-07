package localhelper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/transitiontest"
)

func helperDamageFenceCommand() hostruntime.CheckpointDamageFenceCommand {
	q, _ := helperPrelaunchFixture()
	c, _ := transitiontest.DamageFence(q.Resume, strings.Repeat("6", 32), strings.Repeat("f1", 16))
	return c
}

type checkpointDamageFencerFake struct {
	runtimeFake
	calls   int
	lookups int
	result  *hostruntime.CheckpointDamageFenceResult
	replay  bool
	err     error
}

func (f *checkpointDamageFencerFake) FenceCheckpointDamageReceipt(_ context.Context, c hostruntime.CheckpointDamageFenceCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointDamageFenceResult], error) {
	f.calls++
	var z hostruntime.ExecutedReceipt[hostruntime.CheckpointDamageFenceResult]
	if f.err != nil {
		return z, f.err
	}
	r := hostruntime.CheckpointDamageFenceResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Diagnosis: c.Observation.Diagnosis, CompletedAt: time.Now().UTC()}
	r.Diagnosis.ObservedAt = c.IssuedAt
	if f.result != nil {
		r = *f.result
	}
	if f.replay {
		raw, _ := json.Marshal(r)
		h := sha256.Sum256(raw)
		return hostruntime.ExecutedReceipt[hostruntime.CheckpointDamageFenceResult]{Result: r, ExistingResultSHA256: hex.EncodeToString(h[:])}, nil
	}
	return hostruntime.ExecutedReceipt[hostruntime.CheckpointDamageFenceResult]{Result: r}, nil
}

func (f *checkpointDamageFencerFake) LookupCheckpointDamageFence(_ context.Context, c hostruntime.CheckpointDamageFenceCommand) (hostruntime.CheckpointDamageFenceResult, bool, error) {
	f.lookups++
	if f.result == nil {
		return hostruntime.CheckpointDamageFenceResult{}, false, f.err
	}
	return *f.result, true, f.err
}

// CKP-10 slice S2: the helper's fence route binds exactly its own grant
// family (scope, command digest, node, generation and fence operation), never
// consults the current generation, binds a fresh receipt's grant at its
// completion time and a replay at entry, and answers only a receipt bound to
// the command. The lookup takes no grant and changes nothing.
func TestCheckpointDamageFenceHelperRoute(t *testing.T) {
	for _, kind := range []string{"valid", "replay", "probe_grant", "abort_grant", "resume_grant", "other_node", "other_generation", "resume_operation", "other_command", "invalid_result", "manager_error", "unsupported_manager", "late_receipt"} {
		t.Run(kind, func(t *testing.T) {
			c := helperDamageFenceCommand()
			r := c.Resume()
			signer := sec15Signer(t)
			scope, node, generation, op, hash := executiongrant.CheckpointDamageFenceScope, r.Manifest.Source.NodeID, r.Identity.NodeGenerationSHA256, c.OperationID, c.SHA256()
			switch kind {
			case "probe_grant":
				scope = executiongrant.CheckpointDamageProbeScope
			case "abort_grant":
				scope = executiongrant.CheckpointAbortScope
			case "resume_grant":
				scope = executiongrant.CheckpointResumeScope
			case "other_node":
				node = "node-other"
			case "other_generation":
				generation = strings.Repeat("0", 64)
			case "resume_operation":
				op = r.Identity.OperationID
			case "other_command":
				hash = strings.Repeat("0", 64)
			}
			now := time.Now().UTC()
			grant, e := signer.SignCheckpoint(scope, hash, node, generation, op, now, now.Add(20*time.Second))
			if e != nil {
				t.Fatal(e)
			}
			fake := &checkpointDamageFencerFake{replay: kind == "replay"}
			switch kind {
			case "manager_error":
				fake.err = hostruntime.ErrRecoveryRequired
			case "invalid_result":
				bad := hostruntime.CheckpointDamageFenceResult{Version: 1, Command: c, CommandSHA256: strings.Repeat("0", 64), Diagnosis: c.Observation.Diagnosis, CompletedAt: now}
				fake.result = &bad
			case "late_receipt":
				// A fresh receipt stamped after the grant expired.
				late := hostruntime.CheckpointDamageFenceResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Diagnosis: c.Observation.Diagnosis, CompletedAt: now.Add(time.Hour)}
				late.Diagnosis.ObservedAt = c.IssuedAt
				fake.result = &late
			}
			var manager persistentRuntime = fake
			if kind == "unsupported_manager" {
				manager = &runtimeFake{}
			}
			h := &runtimeHandler{manager: manager, trust: RuntimeTrust{NodeID: r.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Error("the fence consulted the current generation")
				return hostruntime.GenerationObservation{}, nil
			}}
			w := sec15Post(h, checkpointPrefix+"damage-fence", RuntimeCheckpointDamageFenceRequest{Command: c, Grant: grant})
			switch kind {
			case "valid", "replay":
				var out hostruntime.CheckpointDamageFenceResult
				if w.Code != 200 || fake.calls != 1 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.ValidFor(c) {
					t.Fatal(w.Code, w.Body.String())
				}
			case "invalid_result", "manager_error", "late_receipt":
				if w.Code != 409 || fake.calls != 1 {
					t.Fatal(w.Code, fake.calls)
				}
			case "unsupported_manager":
				if w.Code != 409 {
					t.Fatal(w.Code)
				}
			default:
				if w.Code != 403 || fake.calls != 0 {
					t.Fatal("unauthorized fence reached the manager", w.Code, fake.calls)
				}
			}
		})
	}
}

func TestCheckpointDamageFenceHelperLookup(t *testing.T) {
	c := helperDamageFenceCommand()
	r := c.Resume()
	signer := sec15Signer(t)
	stored := hostruntime.CheckpointDamageFenceResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Diagnosis: c.Observation.Diagnosis, CompletedAt: c.IssuedAt}
	for _, kind := range []string{"found", "absent", "foreign"} {
		t.Run(kind, func(t *testing.T) {
			fake := &checkpointDamageFencerFake{}
			switch kind {
			case "found":
				fake.result = &stored
			case "foreign":
				other := stored
				other.CommandSHA256 = strings.Repeat("0", 64)
				fake.result = &other
			}
			h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: r.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
			w := sec15Post(h, checkpointPrefix+"damage-fence-lookup", checkpointDamageFenceLookupRequest{Command: c})
			var out checkpointLookup[hostruntime.CheckpointDamageFenceResult]
			switch kind {
			case "found":
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Found || out.Result == nil || !out.Result.ValidFor(c) || out.CommandSHA256 != c.SHA256() {
					t.Fatal(w.Code, w.Body.String())
				}
			case "absent":
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Found || out.Result != nil {
					t.Fatal(w.Code, w.Body.String())
				}
			case "foreign":
				if w.Code != 409 {
					t.Fatal("a foreign receipt was answered", w.Code)
				}
			}
			if fake.calls != 0 || fake.lookups != 1 {
				t.Fatal("lookup ran the fence", fake.calls, fake.lookups)
			}
		})
	}
}
