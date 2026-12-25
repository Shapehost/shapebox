package checkpoint

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOwnershipRetiredAttemptCannotReplayAfterRetry(t *testing.T) {
	s, _, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	first := resumeIdentity(m)
	if _, fresh, e := s.ClaimResume(ctx, m.CheckpointID, pin, first, m.Compatibility); e != nil || !fresh {
		t.Fatal(e)
	}
	receipt := UnlaunchedResumeRetirement{Version: 1, Resume: first, ManifestSHA256: pin, ReceiptSHA256: strings.Repeat("3", 64), QuarantineSHA256: strings.Repeat("4", 64), RetainedDiskMiB: 4096, RetiredAt: m.CreatedAt.Add(2 * time.Second)}
	o, e := s.RecordUnlaunchedResumeRetirement(ctx, m.CheckpointID, pin, receipt)
	if e != nil || o.Phase != "resume_retryable" || o.Revision != 3 || o.Resume != nil || o.Runtime != nil || o.ResumeExit != nil {
		t.Fatalf("retirement %+v %v", o, e)
	}
	if _, _, e = s.ClaimResume(ctx, m.CheckpointID, pin, first, m.Compatibility); e == nil {
		t.Fatal("old claim replay accepted")
	}
	next := first
	next.OperationID = strings.Repeat("5", 32)
	next.AssignmentID = strings.Repeat("6", 32)
	next.CommandSHA256 = strings.Repeat("7", 64)
	next.MachineGeneration++
	next.PreviousRetirementSHA256 = receipt.SHA256()
	wrong := next
	wrong.PreviousRetirementSHA256 = strings.Repeat("8", 64)
	if _, _, e = s.ClaimResume(ctx, m.CheckpointID, pin, wrong, m.Compatibility); e == nil {
		t.Fatal("unbound predecessor accepted")
	}
	if _, fresh, e := s.ClaimResume(ctx, m.CheckpointID, pin, next, m.Compatibility); e != nil || !fresh {
		t.Fatal("new retry", e)
	}
	if _, _, e = s.ClaimResume(ctx, m.CheckpointID, pin, first, m.Compatibility); e == nil {
		t.Fatal("old claim accepted after next owner")
	}
	replay, e := s.RecordUnlaunchedResumeRetirement(ctx, m.CheckpointID, pin, receipt)
	if e != nil || replay.Resume == nil || *replay.Resume != next || replay.Revision != 4 {
		t.Fatal("receipt replay changed current owner", e)
	}
	changed := receipt
	changed.RetainedDiskMiB--
	if _, e = s.RecordUnlaunchedResumeRetirement(ctx, m.CheckpointID, pin, changed); e == nil {
		t.Fatal("changed replay accepted")
	}

	// The retry cannot have exited before its predecessor was retired,
	// even when the proof identifies the right runtime and postdates the source exit.
	run := RuntimeIdentity{OperationID: next.OperationID, CommandSHA256: next.CommandSHA256, HostBootID: m.Compatibility.HostBootID, PID: 101, StartTicks: 124, CgroupDevice: 1, CgroupInode: 43}
	running, e := s.RecordResumeRunning(ctx, m.CheckpointID, pin, next, run)
	if e != nil {
		t.Fatal(e)
	}
	exit := ExitProof{Runtime: run, ReceiptSHA256: strings.Repeat("9", 64), ExitedAt: receipt.RetiredAt.Add(-time.Nanosecond)}
	if _, e = s.RecordResumeExit(ctx, m.CheckpointID, pin, next, exit); !errors.Is(e, ErrConflict) {
		t.Fatal("out-of-order retry exit", e)
	}
	held, e := s.Ownership(ctx, m.CheckpointID, pin)
	if e != nil || OwnershipSHA256(held) != OwnershipSHA256(running) {
		t.Fatal("rejected exit changed the running owner", e)
	}
	forged := running
	forged.Phase = "resume_exited"
	forged.Revision++
	forged.ResumeExit = &exit
	if forged.ValidFor(m) {
		t.Fatal("stored out-of-order retry exit accepted")
	}
	exit.ExitedAt = receipt.RetiredAt
	if _, e = s.RecordResumeExit(ctx, m.CheckpointID, pin, next, exit); e != nil {
		t.Fatal("ordered retry exit", e)
	}
}

func TestOwnershipRetryGenerationBoundAndHistory(t *testing.T) {
	_, _, m, _ := storeFixture(t)
	m.Source.Generation = 1023
	first := resumeIdentity(m)
	receipt := UnlaunchedResumeRetirement{Version: 1, Resume: first, ManifestSHA256: m.SHA256(), ReceiptSHA256: strings.Repeat("3", 64), QuarantineSHA256: strings.Repeat("4", 64), RetiredAt: m.CreatedAt.Add(2 * time.Second)}
	next := first
	next.OperationID = strings.Repeat("5", 32)
	next.AssignmentID = strings.Repeat("6", 32)
	next.MachineGeneration = 1025
	next.PreviousRetirementSHA256 = receipt.SHA256()
	if resumeValidAfterRetirements(next, m, []UnlaunchedResumeRetirement{receipt}) {
		t.Fatal("generation limit bypassed")
	}
	// The last legal retry follows a retired generation 1023 attempt.
	m.Source.Generation = 1022
	receipt.Resume = resumeIdentity(m)
	receipt.ManifestSHA256 = m.SHA256()
	next.MachineGeneration = 1024
	next.PreviousRetirementSHA256 = receipt.SHA256()
	history := []UnlaunchedResumeRetirement{receipt}
	exit := sourceProof(m)
	if !ResumeIdentityValidFor(next, m, history, exit) {
		t.Fatal("valid generation 1024 retry rejected")
	}
	changed := m
	changed.Source.Generation++
	if ResumeIdentityValidFor(next, changed, history, exit) {
		t.Fatal("generation 1024 retry accepted with a different source generation")
	}

	m.Source.Generation = 5
	first = resumeIdentity(m)
	receipt.Resume = first
	receipt.ManifestSHA256 = m.SHA256()
	next = first
	next.OperationID = strings.Repeat("5", 32)
	next.AssignmentID = strings.Repeat("6", 32)
	next.MachineGeneration++
	next.PreviousRetirementSHA256 = receipt.SHA256()
	if !ResumeIdentityValidFor(next, m, []UnlaunchedResumeRetirement{receipt}, sourceProof(m)) {
		t.Fatal("valid chain rejected")
	}
	receipt.ReceiptSHA256 = ""
	if ResumeIdentityValidFor(next, m, []UnlaunchedResumeRetirement{receipt}, sourceProof(m)) {
		t.Fatal("incomplete history accepted")
	}
}
