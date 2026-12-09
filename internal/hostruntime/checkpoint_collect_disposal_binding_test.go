package hostruntime

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// disposalReceiptFixture is a complete typed disposal receipt of retired, as
// the disposal executor publishes it.
func disposalReceiptFixture(retired CheckpointResumeRetirementResult, operation string, delay time.Duration) CheckpointResumeDisposalResult {
	c := CheckpointResumeDisposalCommand{Version: 1, OperationID: operation, Retirement: retired, IssuedAt: retired.CompletedAt.Add(time.Second)}
	q := CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(5 * time.Minute)}
	p := CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("c", 64), PreparedAt: c.IssuedAt, ExpiresAt: q.ExpiresAt}
	return CheckpointResumeDisposalResult{Version: 1, Command: c, Preparation: p, QuarantineSHA256: retired.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: c.CopyBudgetMiB(), CompletedAt: p.PreparedAt.Add(time.Second + delay)}
}

type versionTwoCollection struct {
	command  CheckpointCollectCommand
	result   CheckpointCollectResult
	retired  CheckpointResumeRetirementResult
	disposal CheckpointResumeDisposalResult
}

// versionTwoCollectionFixture retires the first (never-launched) resume of the
// target, disposes it, and collects the target consumed by the exact version 2
// retry, with the disposal's own store reference.
func versionTwoCollectionFixture(t *testing.T) versionTwoCollection {
	t.Helper()
	c, _ := checkpointCollectFixture()
	retirement, retired := retirementFixture(c.Resume.Command, c.Target.SourceExit)
	owner, e := retirement.ExpectedOwnership.WithUnlaunchedRetirement(c.Target.Manifest, retired.StoreRetirement())
	if e != nil {
		t.Fatal(e)
	}
	disposal := disposalReceiptFixture(retired, strings.Repeat("8", 32), 0)
	resume := c.Resume.Command
	resume.Version = 2
	resume.RetryOwnership = &owner
	resume.Identity.OperationID = strings.Repeat("6", 32)
	resume.Identity.AssignmentID = strings.Repeat("7", 32)
	resume.Identity.MachineGeneration++
	resume.Identity.PreviousRetirementSHA256 = retired.StoreRetirement().SHA256()
	resume.IssuedAt = disposal.CompletedAt.Add(time.Second)
	c.Resume.Command = resume
	c.Resume.Runtime = checkpointRuntimeFixture(resume.Identity.OperationID, resume.SHA256(), resume.CurrentCompatibility.HostBootID)
	c.Resume.Status.OperationID = resume.Identity.OperationID
	c.Resume.Status.CommandSHA256 = resume.SHA256()
	c.Resume.Status.StartedAt = resume.IssuedAt.Add(time.Second)
	c.Resume.CompletedAt = c.Resume.Status.StartedAt.Add(time.Second)
	source := c.Successor.Command.Source
	source.StartOperationID = resume.Identity.OperationID
	source.StartCommandSHA256 = resume.SHA256()
	source.Generation = resume.Identity.MachineGeneration
	source.AssignmentID = resume.Identity.AssignmentID
	c.Successor.Command.Source = source
	c.Successor.Command.IssuedAt = c.Resume.CompletedAt.Add(time.Second)
	c.Successor.Manifest.Source = c.Successor.Command.ManifestSource()
	c.Successor.Manifest.CreatedAt = c.Successor.Command.IssuedAt.Add(time.Second)
	c.Successor.SourceExit.Runtime = c.Resume.Runtime
	c.Successor.SourceExit.ExitedAt = c.Successor.Manifest.CreatedAt.Add(time.Second)
	c.Successor.CompletedAt = c.Successor.SourceExit.ExitedAt.Add(time.Second)
	c.Version = 2
	c.ResumeDisposals = []checkpoint.ResumeRetirementDisposalReference{disposal.StoreDisposal()}
	if !c.Valid() || !disposal.ValidFor(disposal.Command) {
		t.Fatal("invalid version 2 collection fixture")
	}
	o := owner
	identity := resume.ResumeIdentity()
	o.Resume = &identity
	o.Runtime = &c.Resume.Runtime
	o.ResumeExit = &c.Successor.SourceExit
	o.Phase = "retired"
	o.Revision += 4
	collected := c.Successor.CompletedAt.Add(time.Second)
	r := CheckpointCollectResult{Version: 1, Command: c, Collection: checkpoint.CollectionReceipt{Version: 2, Manifest: c.Target.Manifest, Ownership: o, ResumeDisposals: c.ResumeDisposals, CollectedAt: collected}, CompletedAt: collected, ArtifactsRemoved: true, BackingRemoved: true}
	if !r.ValidFor(c) {
		t.Fatal("invalid version 2 collection result fixture")
	}
	return versionTwoCollection{command: c, result: r, retired: retired, disposal: disposal}
}

func requireDisposalBinding(t *testing.T, e error, reason string) {
	t.Helper()
	var refusal *ResumeDisposalBindingRefusal
	if reason == "" {
		if e != nil {
			t.Fatal("exact typed receipt refused", e)
		}
		return
	}
	if !errors.As(e, &refusal) || refusal.Reason != reason {
		t.Fatalf("want refusal %q, got %v", reason, e)
	}
}

func TestCollectionResumeDisposalsBindExactTypedReceipts(t *testing.T) {
	f := versionTwoCollectionFixture(t)
	requireDisposalBinding(t, BindCollectionResumeDisposals(f.command, []CheckpointResumeDisposalResult{f.disposal}), "")
	requireDisposalBinding(t, BindCollectionResultResumeDisposals(f.result, []CheckpointResumeDisposalResult{f.disposal}), "")
}

// TestCollectionResumeDisposalBindingRefusals pins one named refusal per
// check. Every case is refused regardless, but each check reports its own
// reason first, so disabling any one check changes a pinned reason (or
// accepts) and fails its case.
func TestCollectionResumeDisposalBindingRefusals(t *testing.T) {
	f := versionTwoCollectionFixture(t)
	exit := f.command.Target.SourceExit

	// A receipt of a different checkpoint (another machine's lineage).
	s, m, r := checkpointCommandFixture()
	s.Source.MachineID = strings.Repeat("9", 32)
	m.Source = s.ManifestSource()
	r.Manifest = m
	r.ManifestSHA256 = m.SHA256()
	r.ProfileSHA256 = s.Source.ProfileSHA256
	r.Identity.OperationID = strings.Repeat("2", 32)
	_, otherRetired := retirementFixture(r, exit)
	foreignCheckpoint := disposalReceiptFixture(otherRetired, strings.Repeat("3", 32), 0)
	// A receipt of the same checkpoint resumed under another owner profile.
	profiled := f.retired.Command.Resume
	profiled.ProfileSHA256 = strings.Repeat("4", 64)
	_, profiledRetired := retirementFixture(profiled, exit)
	foreignProfile := disposalReceiptFixture(profiledRetired, strings.Repeat("8", 32), 0)
	// A receipt of another retirement of the same attempt (not ownership
	// attempt 0): the retired copy differs.
	other := f.retired
	other.CompletedAt = other.CompletedAt.Add(time.Second)
	stale := disposalReceiptFixture(other, strings.Repeat("8", 32), 0)
	// A different, equally valid disposal receipt of the exact attempt.
	substituted := disposalReceiptFixture(f.retired, strings.Repeat("8", 32), time.Second)
	invalid := f.disposal
	invalid.ObjectsRemoved = false
	for _, fixture := range []CheckpointResumeDisposalResult{foreignCheckpoint, foreignProfile, stale, substituted} {
		if fixture.SHA256() == f.disposal.SHA256() {
			t.Fatal("tamper fixture equals the exact receipt")
		}
		if !fixture.ValidFor(fixture.Command) {
			t.Fatal("tamper fixture must be a self-valid typed receipt")
		}
	}
	legacy, _ := checkpointCollectFixture()
	cases := []struct {
		name     string
		command  CheckpointCollectCommand
		receipts []CheckpointResumeDisposalResult
		reason   string
	}{
		{"missing", f.command, nil, DisposalBindingMissing},
		{"extra", f.command, []CheckpointResumeDisposalResult{f.disposal, foreignCheckpoint}, DisposalBindingExtra},
		{"duplicated", f.command, []CheckpointResumeDisposalResult{f.disposal, f.disposal}, DisposalBindingDuplicated},
		{"duplicated_disposal_of_attempt", f.command, []CheckpointResumeDisposalResult{f.disposal, substituted}, DisposalBindingDuplicated},
		{"invalid_receipt", f.command, []CheckpointResumeDisposalResult{invalid}, DisposalBindingInvalidReceipt},
		{"foreign_checkpoint", f.command, []CheckpointResumeDisposalResult{foreignCheckpoint}, DisposalBindingForeign},
		{"foreign_profile", f.command, []CheckpointResumeDisposalResult{foreignProfile}, DisposalBindingForeign},
		{"stale_retirement", f.command, []CheckpointResumeDisposalResult{stale}, DisposalBindingStale},
		{"substituted_receipt", f.command, []CheckpointResumeDisposalResult{substituted}, DisposalBindingSubstituted},
		{"version_1_with_receipt", legacy, []CheckpointResumeDisposalResult{f.disposal}, DisposalBindingExtra},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			requireDisposalBinding(t, BindCollectionResumeDisposals(c.command, c.receipts), c.reason)
		})
	}
	t.Run("version_1_unchanged", func(t *testing.T) {
		requireDisposalBinding(t, BindCollectionResumeDisposals(legacy, nil), "")
	})
	t.Run("invalid_result", func(t *testing.T) {
		bad := f.result
		bad.Collection.ResumeDisposals = nil
		requireDisposalBinding(t, BindCollectionResultResumeDisposals(bad, []CheckpointResumeDisposalResult{f.disposal}), DisposalBindingInvalidReferences)
	})
	t.Run("invalid_command", func(t *testing.T) {
		bad := f.command
		bad.OperationID = bad.Target.Manifest.CheckpointID
		requireDisposalBinding(t, BindCollectionResumeDisposals(bad, []CheckpointResumeDisposalResult{f.disposal}), DisposalBindingInvalidReferences)
	})
	t.Run("invalid_references", func(t *testing.T) {
		requireDisposalBinding(t, BindResumeDisposalReceipts(f.command.Target.Manifest, f.command.ProfileSHA256, *f.command.Resume.Command.RetryOwnership, nil, []CheckpointResumeDisposalResult{f.disposal}), DisposalBindingInvalidReferences)
	})
}
