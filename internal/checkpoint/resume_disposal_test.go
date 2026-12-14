package checkpoint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func disposedOwnershipFixture(t *testing.T) (*Store, string, Manifest, []ResumeRetirementDisposalReference) {
	t.Helper()
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	identity := resumeIdentity(m)
	if _, _, e := s.ClaimResume(ctx, m.CheckpointID, pin, identity, m.Compatibility); e != nil {
		t.Fatal(e)
	}
	retirement := UnlaunchedResumeRetirement{Version: 1, Resume: identity, ManifestSHA256: pin, ReceiptSHA256: strings.Repeat("3", 64), QuarantineSHA256: strings.Repeat("4", 64), RetainedDiskMiB: 128, RetiredAt: m.CreatedAt.Add(2 * time.Second)}
	if _, e := s.RecordUnlaunchedResumeRetirement(ctx, m.CheckpointID, pin, retirement); e != nil {
		t.Fatal(e)
	}
	refs := []ResumeRetirementDisposalReference{{Version: 1, OperationID: strings.Repeat("5", 32), RetirementSHA256: retirement.SHA256(), ReceiptSHA256: strings.Repeat("6", 64), DisposedAt: retirement.RetiredAt.Add(time.Second)}}
	return s, root, m, refs
}
func TestResumeDisposalExplicitCollectionWithoutInventedExit(t *testing.T) {
	s, root, m, refs := disposedOwnershipFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.Retire(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("legacy retirement accepted v2")
	}
	if _, e := s.Collect(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("legacy collection accepted v2")
	}
	if _, e := s.RetireAfterResumeDisposals(ctx, m.CheckpointID, pin, nil); e == nil {
		t.Fatal("missing disposal refs accepted")
	}
	changed := append([]ResumeRetirementDisposalReference(nil), refs...)
	changed[0].RetirementSHA256 = strings.Repeat("7", 64)
	if _, e := s.RetireAfterResumeDisposals(ctx, m.CheckpointID, pin, changed); e == nil {
		t.Fatal("wrong retired attempt accepted")
	}
	o, e := s.RetireAfterResumeDisposals(ctx, m.CheckpointID, pin, refs)
	if e != nil || o.Phase != "retired" || o.Revision != 4 || o.Resume != nil || o.Runtime != nil || o.ResumeExit != nil {
		t.Fatal("terminal source-only retirement", e)
	}
	if _, e = s.Collect(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("legacy collector bypassed refs")
	}
	if _, e = os.Stat(filepath.Join(root, m.CheckpointID, MemoryFileName)); e != nil {
		t.Fatal("payload removed before authorized collection", e)
	}
	r, e := s.CollectAfterResumeDisposals(ctx, m.CheckpointID, pin, refs)
	if e != nil || !r.Valid() || r.Version != 2 || !sameResumeDisposals(r.ResumeDisposals, refs) {
		t.Fatal("typed collection", e)
	}
	replay, e := s.CollectAfterResumeDisposals(ctx, m.CheckpointID, pin, refs)
	if e != nil || !replay.CollectedAt.Equal(r.CollectedAt) {
		t.Fatal("exact replay", e)
	}
	changed = append([]ResumeRetirementDisposalReference(nil), refs...)
	changed[0].ReceiptSHA256 = strings.Repeat("8", 64)
	if _, e = s.CollectAfterResumeDisposals(ctx, m.CheckpointID, pin, changed); e == nil {
		t.Fatal("changed proof replay accepted")
	}
}
func TestResumeDisposalCollectionPartialReplayRequiresSameProof(t *testing.T) {
	s, root, m, refs := disposedOwnershipFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.RetireAfterResumeDisposals(ctx, m.CheckpointID, pin, refs); e != nil {
		t.Fatal(e)
	}
	interrupted := errors.New("durable partial collection")
	if _, e := s.collectWithIntegrityAndDisposals(ctx, m.CheckpointID, pin, nil, refs, func(stage string) error {
		if stage == "after-unlink-"+RootFileName {
			return interrupted
		}
		return nil
	}); !errors.Is(e, interrupted) {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(root, m.CheckpointID, RootFileName)); !os.IsNotExist(e) {
		t.Fatal("boundary did not unlink root", e)
	}
	if _, e := s.Collect(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("legacy replay crossed typed intent")
	}
	if r, e := s.CollectAfterResumeDisposals(ctx, m.CheckpointID, pin, refs); e != nil || !r.Valid() {
		t.Fatal("typed partial repair", e)
	}
}

func disposalRetry(m Manifest, ref ResumeRetirementDisposalReference, digit string) ResumeIdentity {
	attempt := resumeIdentity(m)
	attempt.OperationID = strings.Repeat(digit, 32)
	attempt.AssignmentID = strings.Repeat(digit+"8", 16)
	attempt.CommandSHA256 = strings.Repeat(digit, 64)
	attempt.MachineGeneration++
	attempt.PreviousRetirementSHA256 = ref.RetirementSHA256
	return attempt
}

func TestResumeDisposalCompetingRetriesPinBackingUntilExactExit(t *testing.T) {
	s, root, m, refs := disposedOwnershipFixture(t)
	other, err := Open(root, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ctx := context.Background()
	id, pin := m.CheckpointID, m.SHA256()
	initial, err := s.Ownership(ctx, id, pin)
	if err != nil {
		t.Fatal(err)
	}
	candidates := []ResumeIdentity{disposalRetry(m, refs[0], "6"), disposalRetry(m, refs[0], "7")}
	for i, attempt := range candidates {
		if !resumeValidAfterRetirements(attempt, m, initial.RetiredAttempts) {
			t.Fatalf("invalid candidate %d", i)
		}
	}
	type result struct {
		attempt ResumeIdentity
		owner   Ownership
		fresh   bool
		err     error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for i, store := range []*Store{s, other} {
		attempt := candidates[i]
		go func() {
			<-start
			o, fresh, err := store.ClaimResume(ctx, id, pin, attempt, m.Compatibility)
			results <- result{attempt, o, fresh, err}
		}()
	}
	close(start)
	win, lose := <-results, <-results
	if !win.fresh {
		win, lose = lose, win
	}
	if !win.fresh || win.err != nil || lose.fresh || !errors.Is(lose.err, ErrConflict) {
		t.Fatalf("competing claims got (%t, %v) and (%t, %v)", win.fresh, win.err, lose.fresh, lose.err)
	}
	next := win.attempt
	if win.owner.Resume == nil || *win.owner.Resume != next || win.owner.Phase != "resume_claimed" {
		t.Fatal("claim did not bind the winner")
	}
	assertPinned := func(want Ownership) {
		t.Helper()
		if _, err := other.RetireAfterResumeDisposals(ctx, id, pin, refs); !errors.Is(err, ErrBusy) {
			t.Fatalf("retire during %s: %v", want.Phase, err)
		}
		if _, err := other.CollectAfterResumeDisposals(ctx, id, pin, refs); !errors.Is(err, ErrBusy) {
			t.Fatalf("collect during %s: %v", want.Phase, err)
		}
		if _, err := other.Verify(ctx, id, pin); err != nil {
			t.Fatal("backing verification", err)
		}
		if got, err := other.Ownership(ctx, id, pin); err != nil || OwnershipSHA256(got) != OwnershipSHA256(want) {
			t.Fatalf("changed owner during %s: %v", want.Phase, err)
		}
	}
	assertPinned(win.owner)
	run := RuntimeIdentity{OperationID: next.OperationID, CommandSHA256: next.CommandSHA256, HostBootID: m.Compatibility.HostBootID, PID: 101, StartTicks: 124, CgroupDevice: 1, CgroupInode: 43}
	running, err := s.RecordResumeRunning(ctx, id, pin, next, run)
	if err != nil {
		t.Fatal(err)
	}
	exit := ExitProof{Runtime: run, ReceiptSHA256: strings.Repeat("9", 64), ExitedAt: refs[0].DisposedAt.Add(time.Second)}
	wrong := exit
	wrong.Runtime.StartTicks++
	if _, err := other.RecordResumeExit(ctx, id, pin, next, wrong); !errors.Is(err, ErrConflict) {
		t.Fatal("mismatched runtime exit", err)
	}
	assertPinned(running)
	if _, err := s.RecordResumeExit(ctx, id, pin, next, exit); err != nil {
		t.Fatal(err)
	}
	if _, err := other.RetireAfterResumeDisposals(ctx, id, pin, refs); err != nil {
		t.Fatal(err)
	}
	if _, fresh, err := s.ClaimResume(ctx, id, pin, lose.attempt, m.Compatibility); fresh || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("claim after retirement", fresh, err)
	}
	receipt, err := other.CollectAfterResumeDisposals(ctx, id, pin, refs)
	if err != nil || !receipt.Valid() || receipt.Ownership.ResumeExit == nil || *receipt.Ownership.ResumeExit != exit {
		t.Fatal("collection missing exact exit", err)
	}
	if _, err := os.Stat(filepath.Join(root, id)); !os.IsNotExist(err) {
		t.Fatal("backing directory after collection", err)
	}
	if replay, err := s.CollectAfterResumeDisposals(ctx, id, pin, refs); err != nil || !replay.CollectedAt.Equal(receipt.CollectedAt) {
		t.Fatal("collection replay", err)
	}
}

func TestResumeDisposalRetirementRacesRetry(t *testing.T) {
	s, root, m, refs := disposedOwnershipFixture(t)
	other, err := Open(root, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ctx := context.Background()
	id, pin := m.CheckpointID, m.SHA256()
	next := disposalRetry(m, refs[0], "6")
	start := make(chan struct{})
	retired := make(chan error, 1)
	go func() {
		<-start
		_, err := other.RetireAfterResumeDisposals(ctx, id, pin, refs)
		retired <- err
	}()
	close(start)
	claim, fresh, claimErr := s.ClaimResume(ctx, id, pin, next, m.Compatibility)
	retireErr := <-retired
	got, err := other.Ownership(ctx, id, pin)
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case fresh && claimErr == nil && errors.Is(retireErr, ErrBusy):
		if got.Phase != "resume_claimed" || OwnershipSHA256(got) != OwnershipSHA256(claim) {
			t.Fatal("winning claim not retained")
		}
		if _, err := other.CollectAfterResumeDisposals(ctx, id, pin, refs); !errors.Is(err, ErrBusy) {
			t.Fatal("collection during winning claim", err)
		}
		if _, err := s.Verify(ctx, id, pin); err != nil {
			t.Fatal(err)
		}
	case !fresh && errors.Is(claimErr, ErrRecoveryRequired) && retireErr == nil:
		if got.Phase != "retired" || got.Resume != nil {
			t.Fatal("winning retirement retained a successor")
		}
		if receipt, err := s.CollectAfterResumeDisposals(ctx, id, pin, refs); err != nil || !receipt.Valid() {
			t.Fatal("collection after winning retirement", err)
		}
	default:
		t.Fatalf("claim (%t, %v), retirement %v", fresh, claimErr, retireErr)
	}
}
