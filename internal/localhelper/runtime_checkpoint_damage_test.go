package localhelper

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/transitiontest"
)

// CKP-10 slice S1: the helper's damage probe route binds exactly its own
// grant family, never consults the current generation, and answers only a
// diagnosis bound to the probe.

func helperDamageProbe() hostruntime.CheckpointDamageProbe {
	q, _ := helperPrelaunchFixture()
	now := time.Now().UTC()
	return hostruntime.CheckpointDamageProbe{Version: 1, ChallengeID: strings.Repeat("6", 32), Trigger: checkpoint.DamageTriggerResumePreclaim, Resume: q.Resume, IssuedAt: now, ExpiresAt: now.Add(hostruntime.CheckpointDamageProbeWindow)}
}

type checkpointDamageObserverFake struct {
	runtimeFake
	calls int
	bad   bool
	err   error
}

func (f *checkpointDamageObserverFake) ProbeCheckpointDamage(_ context.Context, q hostruntime.CheckpointDamageProbe) (hostruntime.CheckpointDamageObservation, error) {
	f.calls++
	if f.err != nil {
		return hostruntime.CheckpointDamageObservation{}, f.err
	}
	o := hostruntime.CheckpointDamageObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Diagnosis: transitiontest.DamageDiagnosis(q.Resume.Manifest, q.Trigger, time.Now().UTC())}
	if f.bad {
		// A diagnosis of another checkpoint.
		o.Diagnosis = transitiontest.DamageDiagnosis(func() checkpoint.Manifest {
			m := q.Resume.Manifest
			m.CheckpointID = strings.Repeat("e", 32)
			return m
		}(), q.Trigger, time.Now().UTC())
	}
	return o, nil
}

func TestCheckpointDamageProbeHelperRoute(t *testing.T) {
	for _, kind := range []string{"valid", "refusal_probe_grant", "resume_grant", "other_node", "other_generation", "other_operation", "changed_probe", "invalid_result", "manager_error", "unsupported_manager"} {
		t.Run(kind, func(t *testing.T) {
			q := helperDamageProbe()
			if !q.Valid() {
				t.Fatal("fixture")
			}
			c := q.Resume
			signer := sec15Signer(t)
			scope, node, generation, op := executiongrant.CheckpointDamageProbeScope, c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID
			switch kind {
			case "refusal_probe_grant":
				scope = executiongrant.CheckpointResumeRefusalProbeScope
			case "resume_grant":
				scope = executiongrant.CheckpointResumeScope
			case "other_node":
				node = "node-other"
			case "other_generation":
				generation = strings.Repeat("0", 64)
			case "other_operation":
				op = strings.Repeat("0", 32)
			}
			grant, e := signer.SignCheckpoint(scope, q.SHA256(), node, generation, op, time.Now().UTC(), q.ExpiresAt)
			if e != nil {
				t.Fatal(e)
			}
			if kind == "changed_probe" {
				q.ChallengeID = strings.Repeat("2", 32)
			}
			fake := &checkpointDamageObserverFake{bad: kind == "invalid_result"}
			if kind == "manager_error" {
				fake.err = hostruntime.ErrRecoveryRequired
			}
			var manager any = fake
			if kind == "unsupported_manager" {
				manager = &runtimeFake{}
			}
			h := &runtimeHandler{manager: manager.(persistentRuntime), trust: RuntimeTrust{NodeID: c.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
				t.Error("the damage probe consulted the current generation")
				return hostruntime.GenerationObservation{}, nil
			}}
			w := sec15Post(h, checkpointPrefix+"damage-probe", RuntimeCheckpointDamageProbeRequest{Probe: q, Grant: grant})
			switch kind {
			case "valid":
				var out hostruntime.CheckpointDamageObservation
				if w.Code != 200 || fake.calls != 1 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.ValidFor(q) {
					t.Fatal(w.Code, w.Body.String())
				}
			case "invalid_result", "manager_error":
				if w.Code != 409 || fake.calls != 1 {
					t.Fatal(w.Code, fake.calls)
				}
			case "unsupported_manager":
				if w.Code != 409 {
					t.Fatal(w.Code)
				}
			default:
				if w.Code != 403 || fake.calls != 0 {
					t.Fatal("unauthorized probe reached the manager", w.Code, fake.calls)
				}
			}
		})
	}
}

// An expired probe or a trigger S1 does not admit is a bad request.
func TestCheckpointDamageProbeHelperRefusesInvalidProbe(t *testing.T) {
	signer := sec15Signer(t)
	for _, change := range []func(*hostruntime.CheckpointDamageProbe){
		func(q *hostruntime.CheckpointDamageProbe) {
			q.IssuedAt = q.IssuedAt.Add(-time.Minute)
			q.ExpiresAt = q.IssuedAt.Add(time.Second)
		},
		func(q *hostruntime.CheckpointDamageProbe) { q.Trigger = checkpoint.DamageTriggerHistoricalCollect },
		func(q *hostruntime.CheckpointDamageProbe) { q.ExpiresAt = q.IssuedAt.Add(time.Minute) },
	} {
		q := helperDamageProbe()
		change(&q)
		c := q.Resume
		grant, _ := signer.SignCheckpoint(executiongrant.CheckpointDamageProbeScope, strings.Repeat("a", 64), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, time.Now().UTC(), time.Now().UTC().Add(10*time.Second))
		fake := &checkpointDamageObserverFake{}
		h := &runtimeHandler{manager: fake, trust: RuntimeTrust{NodeID: c.Manifest.Source.NodeID, PublicKey: signer.PublicKey()}}
		if w := sec15Post(h, checkpointPrefix+"damage-probe", RuntimeCheckpointDamageProbeRequest{Probe: q, Grant: grant}); w.Code != 400 || fake.calls != 0 {
			t.Fatal(w.Code, fake.calls)
		}
	}
}
