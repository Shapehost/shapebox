package hostruntime

import (
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestfilestream"
)

func retiredWarmGraphFixture(t *testing.T) (guestfilestream.WarmCleanup, checkpointProjection, string) {
	w, g, owner := warmGraphFixture(t)
	first := g.resumes[w.Target.StartOperationID]
	sid := first.Manifest.Source.SuspendOperationID
	intent, result := retirementFixture(first, g.suspended[sid].SourceExit)
	if !result.ValidFor(intent) {
		t.Fatal("retirement fixture")
	}
	retryOwner, e := intent.ExpectedOwnership.WithUnlaunchedRetirement(first.Manifest, result.StoreRetirement())
	if e != nil {
		t.Fatal(e)
	}
	next := first
	next.Version = 2
	next.RetryOwnership = &retryOwner
	next.Identity.OperationID = strings.Repeat("5", 32)
	next.Identity.AssignmentID = strings.Repeat("6", 32)
	next.Identity.MachineGeneration++
	next.Identity.PreviousRetirementSHA256 = result.StoreRetirement().SHA256()
	next.IssuedAt = result.CompletedAt.Add(time.Second)
	if !next.Valid() {
		t.Fatal("retry fixture")
	}
	resumed := g.resumed[first.Identity.OperationID]
	resumed.Command = next
	resumed.Runtime = checkpointRuntimeFixture(next.Identity.OperationID, next.SHA256(), next.CurrentCompatibility.HostBootID)
	resumed.Status.OperationID = next.Identity.OperationID
	resumed.Status.CommandSHA256 = next.SHA256()
	resumed.Status.StartedAt = next.IssuedAt.Add(time.Second)
	resumed.CompletedAt = resumed.Status.StartedAt
	if !resumed.ValidFor(next) {
		t.Fatal("resumed fixture")
	}
	delete(g.resumed, first.Identity.OperationID)
	g.resumes[next.Identity.OperationID] = next
	g.resumed[next.Identity.OperationID] = resumed
	identity := next.ResumeIdentity()
	running := retryOwner
	running.Revision += 2
	running.Phase = "resume_running"
	running.Resume = &identity
	running.Runtime = &resumed.Runtime
	if !running.ValidFor(first.Manifest) {
		t.Fatal("running ownership fixture")
	}
	g.owners[sid] = running
	g.resumeRetirements = map[string]CheckpointResumeRetirementCommand{first.Identity.OperationID: intent}
	g.resumeRetired = map[string]CheckpointResumeRetirementResult{first.Identity.OperationID: result}
	w.Target = warmTarget(next, w.Command.AgentEpoch)
	w.Chain[0].Target = w.Target
	w.Chain[0].RetiredAttempts = running.RetiredAttempts
	return w, g, owner
}
func TestWarmCleanupRetiredAttemptRequiresExactProof(t *testing.T) {
	w, g, owner := retiredWarmGraphFixture(t)
	if e := validateWarmGraph(w, g, owner); e != nil {
		t.Fatal("legitimate retired attempt bridge rejected", e)
	}
	for _, kind := range []string{"missing proof", "missing intent", "unrelated intent", "changed receipt", "wrong chain", "missing history", "gap", "reused assignment", "forged retired completion", "extra unclaimed intent", "wrong previous digest", "different node"} {
		t.Run(kind, func(t *testing.T) {
			w, g, owner := retiredWarmGraphFixture(t)
			id := w.Chain[0].RetiredAttempts[0].Resume.OperationID
			switch kind {
			case "missing proof":
				delete(g.resumeRetired, id)
			case "missing intent":
				delete(g.resumeRetirements, id)
			case "unrelated intent":
				v := g.resumeRetirements[id]
				v.OperationID = strings.Repeat("7", 32)
				g.resumeRetirements[id] = v
			case "changed receipt":
				v := g.resumeRetired[id]
				v.QuarantineSHA256 = strings.Repeat("7", 64)
				g.resumeRetired[id] = v
			case "wrong chain":
				w.Chain[0].RetiredAttempts = append([]checkpoint.UnlaunchedResumeRetirement(nil), w.Chain[0].RetiredAttempts...)
				w.Chain[0].RetiredAttempts[0].ReceiptSHA256 = strings.Repeat("7", 64)
			case "missing history":
				w.Chain[0].RetiredAttempts = nil
			case "gap":
				w.Target.MachineGeneration++
				w.Chain[0].Target = w.Target
			case "reused assignment":
				w.Target.AssignmentID = w.Chain[0].RetiredAttempts[0].Resume.AssignmentID
				w.Chain[0].Target = w.Target
			case "forged retired completion":
				g.resumed[id] = g.resumed[w.Target.StartOperationID]
			case "extra unclaimed intent":
				g.resumes[strings.Repeat("7", 32)] = g.resumes[id]
			case "wrong previous digest":
				w.Chain[0].RetiredAttempts[0].Resume.PreviousRetirementSHA256 = strings.Repeat("7", 64)
			case "different node":
				w.Chain[0].RetiredAttempts[0].Resume.NodeGenerationSHA256 = strings.Repeat("7", 64)
			}
			if validateWarmGraph(w, g, owner) == nil {
				t.Fatal("unsafe chain accepted")
			}
		})
	}
}
