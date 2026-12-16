package checkpointpublication

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

type fenceCase struct {
	m   checkpoint.Manifest
	pin string
	i   FenceIntent
	h   SourceHistory
	r   RelinquishEvidence
}

func plannedFence(t *testing.T) fenceCase {
	t.Helper()
	m := newCrossHostFixture(t).m
	pin := classFixtureHash("independent publication")
	closed := m.CreatedAt.Add(time.Hour)
	i := FenceIntent{Source: ClassMember{m.Source.NodeID, m.Compatibility.HostID}, MachineID: m.Source.MachineID, CheckpointID: m.CheckpointID,
		LocalManifestSHA256: m.SHA256(), DurableManifestSHA256: pin, BootID: m.Compatibility.HostBootID, GenerationSHA256: m.Source.NodeGenerationSHA256,
		Nonce: strings.Repeat("3", 32), RelinquishOperationID: strings.Repeat("4", 32), ClosedAt: closed, IntentAt: closed.Add(time.Minute), CheckedAt: closed.Add(2 * time.Minute)}
	h := SourceHistory{Source: i.Source, MachineID: i.MachineID, IntentNonce: i.Nonce, ObservedAt: i.CheckedAt, ActionCount: 1,
		CurrentCheckpointID: i.CheckpointID, MachineState: "suspended", Durability: "durable", Reachable: true, SuspendExitVerified: true, Complete: true, IssuanceClosed: true, LifecycleSettled: true,
		Actions: []AuthorityRecord{{ID: strings.Repeat("5", 32), MachineID: i.MachineID, NodeID: i.Source.NodeID, Kind: "non_execution", IssuedAt: closed.Add(-time.Hour), ExpiresAt: closed.Add(-time.Minute)}}}
	r := RelinquishEvidence{Source: i.Source, MachineID: i.MachineID, CheckpointID: i.CheckpointID, OperationID: i.RelinquishOperationID, GenerationSHA256: i.GenerationSHA256,
		LocalManifestSHA256: i.LocalManifestSHA256, DurableManifestSHA256: pin, ReceiptSHA256: classFixtureHash("receipt"), AcceptedAt: i.IntentAt.Add(time.Second),
		Authenticated: true, OwnerLocked: true, SourceExited: true, NoResumeClaim: true, NoRuntime: true, DurablyRelinquished: true}
	exit := checkpoint.ExitProof{
		Runtime:       checkpoint.RuntimeIdentity{OperationID: m.Source.StartOperationID, CommandSHA256: m.Source.StartCommandSHA256, HostBootID: i.BootID, PID: 42, StartTicks: 1, CgroupDevice: 2, CgroupInode: 3},
		ReceiptSHA256: classFixtureHash("exit"), ExitedAt: m.CreatedAt.Add(time.Second)}
	o := checkpoint.Ownership{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: i.LocalManifestSHA256, Revision: 1, Phase: "source_exited", SourceExit: &exit}
	r.CommandSHA256 = classFixtureHash("relinquish")
	r.RuntimeAbsenceSHA256 = classFixtureHash("runtime absent")
	o.Relinquishment = &checkpoint.Relinquishment{CheckpointID: m.CheckpointID, ManifestSHA256: i.LocalManifestSHA256,
		DurableManifestSHA256: pin, OperationID: i.RelinquishOperationID, CommandSHA256: r.CommandSHA256,
		NodeGenerationSHA256: i.GenerationSHA256, PriorOwnershipSHA256: checkpoint.OwnershipSHA256(o), RuntimeAbsenceSHA256: r.RuntimeAbsenceSHA256}
	o.Version, o.Revision, o.Phase = 4, 2, "relinquished"
	r.Ownership = o
	r.OwnershipSHA256 = checkpoint.OwnershipSHA256(o)
	return fenceCase{m, pin, i, h, r}
}

func (f fenceCase) check() error { return CheckSourceFence(f.m, f.pin, f.i, f.h, f.r) }

func TestPlannedSourceFence(t *testing.T) {
	f := plannedFence(t)
	if err := f.check(); err != nil {
		t.Fatal(err)
	}
	if err := CheckSourceFence(f.m, f.pin, f.i, f.h, nil); !errors.Is(err, ErrRelinquishRequired) {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		want   error
		mutate func(*fenceCase)
	}{
		{"absent ownership", ErrFenceContradicted, func(f *fenceCase) { f.r.Ownership = checkpoint.Ownership{} }},
		{"other ownership pin", ErrFenceContradicted, func(f *fenceCase) { f.r.OwnershipSHA256 = classFixtureHash("other") }},
		{"command mismatch", ErrFenceContradicted, func(f *fenceCase) { f.r.CommandSHA256 = classFixtureHash("other") }},
		{"absence mismatch", ErrFenceContradicted, func(f *fenceCase) { f.r.RuntimeAbsenceSHA256 = classFixtureHash("other") }},
		{"another publication", ErrFenceContradicted, func(f *fenceCase) {
			f.r.Ownership.Relinquishment.DurableManifestSHA256 = classFixtureHash("other")
			f.r.OwnershipSHA256 = checkpoint.OwnershipSHA256(f.r.Ownership)
		}},
		{"another relinquishment", ErrFenceContradicted, func(f *fenceCase) {
			f.r.Ownership.Relinquishment.OperationID = strings.Repeat("8", 32)
			f.r.OwnershipSHA256 = checkpoint.OwnershipSHA256(f.r.Ownership)
		}},
		{"altered predecessor", ErrFenceContradicted, func(f *fenceCase) {
			f.r.Ownership.Relinquishment.PriorOwnershipSHA256 = classFixtureHash("other")
			f.r.OwnershipSHA256 = checkpoint.OwnershipSHA256(f.r.Ownership)
		}},
		{"local", ErrNotDurable, func(f *fenceCase) { f.h.Durability = "local_only" }},
		{"uploading", ErrNotDurable, func(f *fenceCase) { f.h.Durability = "uploading" }},
		{"upload failed", ErrNotDurable, func(f *fenceCase) { f.h.Durability = "upload_failed" }},
		{"consumed", ErrConsumed, func(f *fenceCase) { f.h.Consumed = true }},
		{"superseded", ErrNotCurrent, func(f *fenceCase) { f.h.CurrentCheckpointID = "" }},
		{"unknown", ErrNotCurrent, func(f *fenceCase) { f.h.MachineState = "Unknown" }},
		{"running", ErrNotCurrent, func(f *fenceCase) { f.h.MachineState = "running" }},
		{"suspend exit", ErrAmbiguous, func(f *fenceCase) { f.h.SuspendExitVerified = false }},
		{"different source", ErrFenceContradicted, func(f *fenceCase) { f.h.Source.HostID = "" }},
		{"different machine", ErrFenceContradicted, func(f *fenceCase) { f.h.MachineID = "" }},
		{"previous intent", ErrFenceContradicted, func(f *fenceCase) { f.h.IntentNonce = "" }},
		{"stale observation", ErrFenceContradicted, func(f *fenceCase) { f.h.ObservedAt = f.i.IntentAt }},
		{"truncated grants", ErrAmbiguous, func(f *fenceCase) { f.h.Actions = nil }},
		{"partial history", ErrAmbiguous, func(f *fenceCase) { f.h.Complete = false }},
		{"open authority", ErrAmbiguous, func(f *fenceCase) { f.h.IssuanceClosed = false }},
		{"missing lifecycle", ErrAmbiguous, func(f *fenceCase) { f.h.LifecycleSettled = false }},
		{"live grant", ErrAmbiguous, func(f *fenceCase) { f.h.Actions[0].ExpiresAt = f.i.CheckedAt }},
		{"unknown grant", ErrAmbiguous, func(f *fenceCase) { f.h.Actions[0].Kind = "future" }},
		{"duplicate grant", ErrFenceContradicted, func(f *fenceCase) { f.h.ActionCount++; f.h.Actions = append(f.h.Actions, f.h.Actions[0]) }},
		{"other grant", ErrFenceContradicted, func(f *fenceCase) { f.h.Actions[0].NodeID = "" }},
		{"old boot", ErrFenceContradicted, func(f *fenceCase) { f.h.OldBootAfterIntent = true }},
		{"disagreement", ErrFenceContradicted, func(f *fenceCase) { f.h.ConflictingFence = true }},
		{"late receipt", ErrFenceContradicted, func(f *fenceCase) { f.h.TransferAlreadyStarted = true }},
		{"nonce", ErrFenceContradicted, func(f *fenceCase) { f.i.Nonce = "" }},
		{"clock tie", ErrFenceContradicted, func(f *fenceCase) { f.i.ClosedAt = f.i.IntentAt }},
		{"other boot", ErrFenceContradicted, func(f *fenceCase) { f.i.BootID = "" }},
		{"wrong pin", ErrFenceContradicted, func(f *fenceCase) { f.pin = classFixtureHash("other") }},
		{"before intent", ErrFenceContradicted, func(f *fenceCase) { f.r.AcceptedAt = f.i.ClosedAt }},
		{"future receipt", ErrFenceContradicted, func(f *fenceCase) { f.r.AcceptedAt = f.i.CheckedAt.Add(time.Second) }},
		{"operation", ErrFenceContradicted, func(f *fenceCase) { f.r.OperationID = f.i.Nonce }},
		{"identity", ErrFenceContradicted, func(f *fenceCase) { f.r.Source.NodeID = "" }},
		{"generation", ErrFenceContradicted, func(f *fenceCase) { f.r.GenerationSHA256 = "" }},
		{"machine", ErrFenceContradicted, func(f *fenceCase) { f.r.MachineID = "" }},
		{"checkpoint", ErrFenceContradicted, func(f *fenceCase) { f.r.CheckpointID = "" }},
		{"local manifest", ErrFenceContradicted, func(f *fenceCase) { f.r.LocalManifestSHA256 = "" }},
		{"remote manifest", ErrFenceContradicted, func(f *fenceCase) { f.r.DurableManifestSHA256 = "" }},
		{"claim", ErrAmbiguous, func(f *fenceCase) { f.r.NoResumeClaim = false }},
		{"runtime", ErrAmbiguous, func(f *fenceCase) { f.r.NoRuntime = false }},
		{"helper", ErrRelinquishRequired, func(f *fenceCase) { f.r.Authenticated = false }},
		{"lock", ErrRelinquishRequired, func(f *fenceCase) { f.r.OwnerLocked = false }},
		{"source phase", ErrRelinquishRequired, func(f *fenceCase) { f.r.SourceExited = false }},
		{"ownership", ErrRelinquishRequired, func(f *fenceCase) { f.r.DurablyRelinquished = false }},
		{"receipt", ErrRelinquishRequired, func(f *fenceCase) { f.r.ReceiptSHA256 = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := plannedFence(t)
			test.mutate(&f)
			if err := f.check(); !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

func TestFailoverSourceFence(t *testing.T) {
	f := plannedFence(t)
	f.h.Reachable = false
	f.i.RelinquishOperationID = ""
	f.i.RevokedAt = f.i.ClosedAt
	check := func(e FenceEvidence, want error) {
		t.Helper()
		if err := CheckSourceFence(f.m, f.pin, f.i, f.h, e); !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	check(nil, ErrFenceRequired)
	check(f.r, ErrFenceRequired)
	power := validPowerEvidence(f.i)
	check(power, nil)
	for _, kind := range []string{"resume", "transition", "cold", "recovery"} {
		a := &f.h.Actions[0]
		a.Kind = kind
		a.NoLaterExecution = false
		a.AcceptedResultSHA256 = ""
		a.SettledAt = time.Time{}
		check(power, ErrAmbiguous)
		a.AcceptedResultSHA256 = classFixtureHash("settled")
		a.SettledAt = f.i.ClosedAt
		check(power, ErrAmbiguous)
		a.NoLaterExecution = true
		check(power, nil)
		a.SettledAt = f.i.IntentAt
		check(power, ErrAmbiguous)
		a.SettledAt = f.i.ClosedAt
	}
	f.h.OldBootAfterIntent = true
	check(power, ErrFenceContradicted)
	f.h.OldBootAfterIntent = false
	f.i.RevokedAt = f.i.IntentAt.Add(30 * time.Second)
	boot := validBootEvidence(f.i)
	check(boot, nil)
	f.h.Actions[0].AcceptedResultSHA256 = ""
	check(boot, ErrAmbiguous)
	f.h.Actions[0].AcceptedResultSHA256 = classFixtureHash("settled")
	f.i.RevokedAt = time.Time{}
	check(boot, ErrFenceRequired)
}

func TestFailoverRejectsReservedSourceBoot(t *testing.T) {
	for _, boot := range []string{"00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff"} {
		f := plannedFence(t)
		f.h.Reachable = false
		f.i.RelinquishOperationID = ""
		f.i.RevokedAt = f.i.ClosedAt
		f.m.Compatibility.HostBootID = boot
		f.i.BootID = boot
		f.i.LocalManifestSHA256 = f.m.SHA256()
		if err := CheckSourceFence(f.m, f.pin, f.i, f.h, validPowerEvidence(f.i)); err != ErrFenceContradicted {
			t.Errorf("reserved source boot %s: %v", boot, err)
		}
	}
}
