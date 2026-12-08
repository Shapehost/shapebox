package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"strings"
	"testing"
	"time"
)

func TestCheckpointCollectionRequiresCompleteDisposalReferences(t *testing.T) {
	c, _ := checkpointCollectFixture()
	retirement, retired := retirementFixture(c.Resume.Command, c.Target.SourceExit)
	owner, e := retirement.ExpectedOwnership.WithUnlaunchedRetirement(c.Target.Manifest, retired.StoreRetirement())
	if e != nil {
		t.Fatal(e)
	}
	resume := c.Resume.Command
	resume.Version = 2
	resume.RetryOwnership = &owner
	resume.Identity.OperationID = strings.Repeat("6", 32)
	resume.Identity.AssignmentID = strings.Repeat("7", 32)
	resume.Identity.MachineGeneration++
	resume.Identity.PreviousRetirementSHA256 = retired.StoreRetirement().SHA256()
	resume.IssuedAt = retired.CompletedAt.Add(time.Second)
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
	ref := checkpoint.ResumeRetirementDisposalReference{Version: 1, OperationID: strings.Repeat("8", 32), RetirementSHA256: retired.StoreRetirement().SHA256(), ReceiptSHA256: strings.Repeat("9", 64), DisposedAt: retired.CompletedAt.Add(time.Second)}
	c.Version = 2
	c.ResumeDisposals = []checkpoint.ResumeRetirementDisposalReference{ref}
	if !c.Valid() {
		t.Fatalf("v2 collection invalid target=%v resume=%v successor=%v", c.Target.ValidFor(c.Target.Command), c.Resume.ValidFor(c.Resume.Command), c.Successor.ValidFor(c.Successor.Command))
	}
	absent := c
	absent.ResumeDisposals = nil
	if absent.Valid() {
		t.Fatal("missing disposal refs accepted")
	}
	legacy := c
	legacy.Version = 1
	legacy.ResumeDisposals = nil
	if legacy.Valid() {
		t.Fatal("v1 command accepted retry history")
	}
	wrong := c
	wrong.ResumeDisposals = append([]checkpoint.ResumeRetirementDisposalReference(nil), c.ResumeDisposals...)
	wrong.ResumeDisposals[0].RetirementSHA256 = strings.Repeat("0", 64)
	if wrong.Valid() {
		t.Fatal("wrong retired attempt accepted")
	}
}
