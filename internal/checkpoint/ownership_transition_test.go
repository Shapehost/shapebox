package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func transitionClaimFixture(t *testing.T) (*Store, string, Manifest, ResumeTransitionProof, ResumeIdentity) {
	t.Helper()
	s, root, m, _ := disposedOwnershipFixture(t)
	prior, e := s.Ownership(context.Background(), m.CheckpointID, m.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	r := ResumeIdentity{OperationID: strings.Repeat("7", 32), AssignmentID: strings.Repeat("8", 32), AssignmentEpoch: 1, MachineGeneration: m.Source.Generation + 2, NodeGenerationSHA256: strings.Repeat("9", 64), CommandSHA256: strings.Repeat("a", 64), PreviousRetirementSHA256: prior.RetiredAttempts[0].SHA256()}
	p := ResumeTransitionProof{Version: 1, TransitionID: strings.Repeat("b", 32), ManifestSHA256: m.SHA256(), PriorOwnershipSHA256: OwnershipSHA256(prior), PriorRevision: prior.Revision, SourceNodeGenerationSHA256: m.Source.NodeGenerationSHA256, TargetNodeGenerationSHA256: r.NodeGenerationSHA256, PolicySHA256: strings.Repeat("c", 64), EvidenceSHA256: strings.Repeat("d", 64), OperationID: r.OperationID, AssignmentID: r.AssignmentID, AssignmentEpoch: r.AssignmentEpoch, MachineGeneration: r.MachineGeneration}
	if !p.ValidFor(m, prior, r) {
		t.Fatal("invalid transition fixture")
	}
	return s, root, m, p, r
}
func TestTransitionClaimDurableFenceReplayAndLegacyRefusal(t *testing.T) {
	s, root, m, p, r := transitionClaimFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	before, e := os.ReadFile(filepath.Join(root, m.CheckpointID+".ownership.json"))
	if e != nil {
		t.Fatal(e)
	}
	out, fresh, e := s.ClaimTransitionResume(ctx, m.CheckpointID, pin, p, r, m.Compatibility)
	if e != nil || !fresh || !out.ValidFor(m) {
		t.Fatal("claim", e)
	}
	prior, _ := json.Marshal(out.PriorOwnership)
	if string(append(prior, '\n')) != string(before) {
		t.Fatal("historical bytes changed")
	}
	replay, fresh, e := s.ClaimTransitionResume(ctx, m.CheckpointID, pin, p, r, m.Compatibility)
	if e != nil || fresh || replay.SHA256() != out.SHA256() {
		t.Fatal("replay", e)
	}
	look, found, e := s.LookupTransitionOwnership(ctx, m.CheckpointID, pin)
	if e != nil || !found || look.SHA256() != out.SHA256() {
		t.Fatal("lookup", e)
	}
	if _, e = s.Ownership(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("legacy reader accepted v3")
	}
	if _, _, e = s.ClaimResume(ctx, m.CheckpointID, pin, r, m.Compatibility); e == nil {
		t.Fatal("legacy claim accepted v3")
	}
	if _, e = s.Retire(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("legacy retire accepted v3")
	}
	if _, e = s.Collect(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("legacy collect accepted v3")
	}
	if _, _, e = s.ReadOwnershipMetadata(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("projection metadata accepted v3")
	}
	if _, e = os.Stat(filepath.Join(root, m.CheckpointID, MemoryFileName)); e != nil {
		t.Fatal("unsupported consumer removed memory", e)
	}
	changed := r
	changed.CommandSHA256 = strings.Repeat("e", 64)
	if _, _, e = s.ClaimTransitionResume(ctx, m.CheckpointID, pin, p, changed, m.Compatibility); e == nil {
		t.Fatal("command substitution")
	}
}
func TestTransitionClaimInvalidBindingsPreserveV2(t *testing.T) {
	changes := map[string]func(*ResumeTransitionProof, *ResumeIdentity){
		"priorhash": func(p *ResumeTransitionProof, r *ResumeIdentity) { p.PriorOwnershipSHA256 = strings.Repeat("1", 64) },
		"revision":  func(p *ResumeTransitionProof, r *ResumeIdentity) { p.PriorRevision++ },
		"manifest":  func(p *ResumeTransitionProof, r *ResumeIdentity) { p.ManifestSHA256 = strings.Repeat("1", 64) },
		"source": func(p *ResumeTransitionProof, r *ResumeIdentity) {
			p.SourceNodeGenerationSHA256 = p.TargetNodeGenerationSHA256
		},
		"target": func(p *ResumeTransitionProof, r *ResumeIdentity) {
			p.TargetNodeGenerationSHA256 = p.SourceNodeGenerationSHA256
		},
		"operation":  func(p *ResumeTransitionProof, r *ResumeIdentity) { r.OperationID = strings.Repeat("1", 32) },
		"assignment": func(p *ResumeTransitionProof, r *ResumeIdentity) { r.AssignmentID = strings.Repeat("1", 32) },
		"epoch":      func(p *ResumeTransitionProof, r *ResumeIdentity) { r.AssignmentEpoch++ },
		"skip":       func(p *ResumeTransitionProof, r *ResumeIdentity) { r.MachineGeneration++; p.MachineGeneration++ },
		"bound": func(p *ResumeTransitionProof, r *ResumeIdentity) {
			r.MachineGeneration = 1025
			p.MachineGeneration = 1025
		},
		"predecessor": func(p *ResumeTransitionProof, r *ResumeIdentity) {
			r.PreviousRetirementSHA256 = strings.Repeat("1", 64)
		},
		"policy":       func(p *ResumeTransitionProof, r *ResumeIdentity) { p.PolicySHA256 = "" },
		"evidence":     func(p *ResumeTransitionProof, r *ResumeIdentity) { p.EvidenceSHA256 = "" },
		"proofversion": func(p *ResumeTransitionProof, r *ResumeIdentity) { p.Version++ },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			s, root, m, p, r := transitionClaimFixture(t)
			path := filepath.Join(root, m.CheckpointID+".ownership.json")
			before, _ := os.ReadFile(path)
			change(&p, &r)
			if _, _, e := s.ClaimTransitionResume(context.Background(), m.CheckpointID, m.SHA256(), p, r, m.Compatibility); e == nil {
				t.Fatal("invalid transition accepted")
			}
			after, _ := os.ReadFile(path)
			if string(before) != string(after) {
				t.Fatal("invalid claim mutated v2")
			}
		})
	}
}
func TestTransitionClaimAtomicBoundariesAndConcurrentClaims(t *testing.T) {
	for _, boundary := range []string{"before_rename", "after_rename", "after_directory_sync"} {
		t.Run(boundary, func(t *testing.T) {
			s, _, m, p, r := transitionClaimFixture(t)
			ctx := context.Background()
			stop := errors.New("interrupted commit")
			if _, fresh, e := s.claimTransitionResume(ctx, m.CheckpointID, m.SHA256(), p, r, m.Compatibility, func(stage string) error {
				if stage == boundary {
					return stop
				}
				return nil
			}); !errors.Is(e, stop) || fresh {
				t.Fatal("wrong ambiguous result", e)
			}
			out, fresh, e := s.ClaimTransitionResume(ctx, m.CheckpointID, m.SHA256(), p, r, m.Compatibility)
			if e != nil || fresh != (boundary == "before_rename") || !out.ValidFor(m) {
				t.Fatal("repair", e)
			}
		})
	}
	t.Run("concurrent", func(t *testing.T) {
		s, _, m, p, r := transitionClaimFixture(t)
		var wg sync.WaitGroup
		results := make(chan bool, 2)
		failures := make(chan error, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, fresh, e := s.ClaimTransitionResume(context.Background(), m.CheckpointID, m.SHA256(), p, r, m.Compatibility)
				results <- fresh
				failures <- e
			}()
		}
		wg.Wait()
		close(results)
		close(failures)
		count := 0
		for fresh := range results {
			if fresh {
				count++
			}
		}
		for e := range failures {
			if e != nil {
				t.Fatal(e)
			}
		}
		if count != 1 {
			t.Fatal("multiple fresh claims", count)
		}
	})
}

func TestTransitionClaimCompetingIdentityAndStrictRead(t *testing.T) {
	s, root, m, p, r := transitionClaimFixture(t)
	ctx := context.Background()
	otherP, otherR := p, r
	otherR.OperationID = strings.Repeat("0", 32)
	otherR.AssignmentID = strings.Repeat("3", 32)
	otherP.OperationID = otherR.OperationID
	otherP.AssignmentID = otherR.AssignmentID
	otherP.TransitionID = strings.Repeat("4", 32)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	freshes := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			pp, rr := p, r
			if i == 1 {
				pp, rr = otherP, otherR
			}
			_, fresh, e := s.ClaimTransitionResume(ctx, m.CheckpointID, m.SHA256(), pp, rr, m.Compatibility)
			errs <- e
			freshes <- fresh
		}(i)
	}
	wg.Wait()
	close(errs)
	close(freshes)
	conflicts, fresh := 0, 0
	for e := range errs {
		if errors.Is(e, ErrConflict) {
			conflicts++
		} else if e != nil {
			t.Fatal(e)
		}
	}
	for f := range freshes {
		if f {
			fresh++
		}
	}
	if conflicts != 1 || fresh != 1 {
		t.Fatal("competing claim escaped", conflicts, fresh)
	}
	path := filepath.Join(root, m.CheckpointID+".ownership.json")
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var record map[string]json.RawMessage
	if e = json.Unmarshal(raw, &record); e != nil {
		t.Fatal(e)
	}
	record["future_authority"] = json.RawMessage(`true`)
	bad, _ := json.Marshal(record)
	if e = os.WriteFile(path, append(bad, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.LookupTransitionOwnership(ctx, m.CheckpointID, m.SHA256()); e == nil {
		t.Fatal("unknown v3 field accepted")
	}
}
