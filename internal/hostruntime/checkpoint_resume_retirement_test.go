package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func retirementFixture(resume ResumeCommand, exit checkpoint.ExitProof) (CheckpointResumeRetirementCommand, CheckpointResumeRetirementResult) {
	identity := resume.ResumeIdentity()
	owner := checkpoint.Ownership{Version: 1, CheckpointID: resume.Manifest.CheckpointID, ManifestSHA256: resume.ManifestSHA256, Revision: 2, Phase: "resume_claimed", SourceExit: &exit, Resume: &identity}
	c := CheckpointResumeRetirementCommand{Version: 1, OperationID: strings.Repeat("1", 32), Resume: resume, ExpectedOwnership: owner, IssuedAt: resume.IssuedAt.Add(time.Second), HistoricalHelperSHA256: strings.Repeat("9", 64), HistoricalProvenanceSHA256: strings.Repeat("8", 64)}
	q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(5 * time.Minute)}
	p := CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), InventorySHA256: strings.Repeat("3", 64), PreparedAt: c.IssuedAt.Add(time.Minute), ExpiresAt: q.ExpiresAt}
	r := CheckpointResumeRetirementResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), Preparation: p, QuarantineSHA256: strings.Repeat("4", 64), RetainedDiskMiB: 4096, CompletedAt: p.PreparedAt.Add(time.Second)}
	return c, r
}
func TestClaimedResumeRetirementContractAndRetry(t *testing.T) {
	_, m, resume := checkpointCommandFixture()
	exit := checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(m.Source.StartOperationID, m.Source.StartCommandSHA256, m.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("b", 64), ExitedAt: m.CreatedAt.Add(time.Second)}
	c, r := retirementFixture(resume, exit)
	if !c.Valid() || !r.ValidFor(c) || r.SHA256() == "" {
		t.Fatal("fixture")
	}
	owner, e := c.ExpectedOwnership.WithUnlaunchedRetirement(m, r.StoreRetirement())
	if e != nil {
		t.Fatal(e)
	}
	retry := resume
	retry.Version = 2
	retry.RetryOwnership = &owner
	retry.Identity.OperationID = strings.Repeat("5", 32)
	retry.Identity.AssignmentID = strings.Repeat("6", 32)
	retry.Identity.MachineGeneration++
	retry.Identity.PreviousRetirementSHA256 = r.StoreRetirement().SHA256()
	retry.IssuedAt = r.CompletedAt.Add(time.Second)
	if !retry.Valid() || retry.SHA256() == "" {
		t.Fatal("complete retry chain rejected")
	}
	legacy := retry
	legacy.Version = 1
	if legacy.Valid() {
		t.Fatal("legacy accepted history")
	}
	bad := retry
	bad.Identity.MachineGeneration++
	if bad.Valid() {
		t.Fatal("generation skip accepted")
	}
	bad = retry
	bad.RetryOwnership = nil
	if bad.Valid() {
		t.Fatal("missing history accepted")
	}
	execution := CheckpointResumeRetirementExecution{Command: c, Preparation: r.Preparation}
	changed := execution
	changed.Preparation.InventorySHA256 = strings.Repeat("7", 64)
	if !execution.Valid() || execution.SHA256() == changed.SHA256() {
		t.Fatal("inventory not grant-bound")
	}
	r.CompletedAt = r.Preparation.ExpiresAt
	if r.ValidFor(c) {
		t.Fatal("expired execution accepted")
	}
}
func TestClaimedResumeRetirementProjectionPreservesCopies(t *testing.T) {
	p, s, resume, put := checkpointProjectionFixture(t)
	c, r := retirementFixture(resume, s.SourceExit)
	put(c.ExpectedOwnership)
	dir := filepath.Join(p.Workspace, "persistent-checkpoints")
	for name, v := range map[string]any{resume.Identity.OperationID + ".resume-intent.json": resume, resume.Identity.OperationID + ".resume-retirement-intent.json": c, resume.Identity.OperationID + ".resume-retired.json": r} {
		if e := writeExclusive(dir, name, v); e != nil {
			t.Fatal(e)
		}
	}
	g, e := readCheckpointProjection(context.Background(), p)
	if e != nil || !g.active {
		t.Fatal("pending owner repair released compute", e)
	}
	owner, e := c.ExpectedOwnership.WithUnlaunchedRetirement(resume.Manifest, r.StoreRetirement())
	if e != nil {
		t.Fatal(e)
	}
	put(owner)
	g, e = readCheckpointProjection(context.Background(), p)
	want := 3 * (s.Manifest.Resources.MemoryMiB + s.Manifest.Resources.DiskMiB + 64)
	if e != nil || g.active || g.diskMiB != want {
		t.Fatal("retained storage accounting", g.active, g.diskMiB, want, e)
	}
	if checkpointResumeFence(dir, resume.Identity.OperationID) == nil {
		t.Fatal("old grant not fenced")
	}
}
