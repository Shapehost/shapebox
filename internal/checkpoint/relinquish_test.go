package checkpoint

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func relinquishRequest(m Manifest) Relinquishment {
	proof := sourceProof(m)
	o := Ownership{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), Revision: 1, Phase: "source_exited", SourceExit: &proof}
	return Relinquishment{CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), DurableManifestSHA256: strings.Repeat("3", 64), OperationID: strings.Repeat("7", 32), CommandSHA256: strings.Repeat("5", 64), NodeGenerationSHA256: m.Source.NodeGenerationSHA256, PriorOwnershipSHA256: OwnershipSHA256(o), RuntimeAbsenceSHA256: strings.Repeat("6", 64)}
}

func TestRelinquishSingleUse(t *testing.T) {
	ctx := t.Context()
	s, root, m, h := exportFixture(t)
	r := relinquishRequest(m)
	refuse := func(r Relinquishment) {
		t.Helper()
		if o, err := s.Relinquish(ctx, r); err == nil || !reflect.DeepEqual(o, Ownership{}) {
			t.Fatal("unexpected receipt", err)
		}
	}
	if err := s.BeginExportHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	refuse(r)
	if err := s.ReleaseExportHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Relinquish(ReadOnlyContext(ctx), r); err == nil {
		t.Fatal("read-only mutation")
	}
	for _, change := range []func(*Relinquishment){
		func(x *Relinquishment) { x.CommandSHA256 = "" },
		func(x *Relinquishment) { x.RuntimeAbsenceSHA256 = "" },
		func(x *Relinquishment) { x.NodeGenerationSHA256 = strings.Repeat("c", 64) },
		func(x *Relinquishment) { x.OperationID = m.Source.StartOperationID },
		func(x *Relinquishment) { x.OperationID = m.Source.SuspendOperationID },
		func(x *Relinquishment) { x.OperationID = m.Source.DiskOwnerOperationID },
		func(x *Relinquishment) { x.DurableManifestSHA256 = x.ManifestSHA256 },
		func(x *Relinquishment) { x.PriorOwnershipSHA256 = x.ManifestSHA256 },
	} {
		bad := r
		change(&bad)
		refuse(bad)
	}
	o, err := s.Relinquish(ctx, r)
	if err != nil || !o.ValidFor(m) || o.Phase != "relinquished" || o.Resume != nil || *o.Relinquishment != r {
		t.Fatal("relinquish", err)
	}
	other, err := Open(root, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	replay, err := other.Relinquish(ctx, r)
	if err != nil || !sameOwnership(replay, o) {
		t.Fatal("changed replay", err)
	}
	for _, change := range []func(*Relinquishment){
		func(x *Relinquishment) { x.OperationID = strings.Repeat("a", 32) },
		func(x *Relinquishment) { x.RuntimeAbsenceSHA256 = strings.Repeat("0", 64) },
		func(x *Relinquishment) { x.DurableManifestSHA256 = strings.Repeat("0", 64) },
		func(x *Relinquishment) { x.CommandSHA256 = strings.Repeat("0", 64) },
	} {
		bad := r
		change(&bad)
		refuse(bad)
	}
	if _, fresh, err := s.ClaimResume(ctx, r.CheckpointID, r.ManifestSHA256, resumeIdentity(m), m.Compatibility); err == nil || fresh {
		t.Fatal("resumed after relinquish")
	}
	if _, err := s.Retire(ctx, r.CheckpointID, r.ManifestSHA256); err == nil {
		t.Fatal("ordinary retirement")
	}
	if _, err := s.Collect(ctx, r.CheckpointID, r.ManifestSHA256); err == nil {
		t.Fatal("ordinary collection")
	}
	if err := s.BeginExportHold(ctx, h); err == nil {
		t.Fatal("export after relinquish")
	}
	if _, after, err := s.ReadOwnershipMetadata(ctx, r.CheckpointID, r.ManifestSHA256); err != nil || !sameOwnership(after, o) {
		t.Fatal("lost custody", err)
	}
	for _, change := range []func(*Ownership){
		func(x *Ownership) { x.Version = 1 },
		func(x *Ownership) { x.Version = 2 },
		func(x *Ownership) { x.Version = 3 },
		func(x *Ownership) { x.Phase = "source_exited" },
		func(x *Ownership) { x.Revision++ },
		func(x *Ownership) { x.Relinquishment = nil },
		func(x *Ownership) { x.SourceExit = nil },
		func(x *Ownership) { v := resumeIdentity(m); x.Resume = &v },
		func(x *Ownership) { x.Runtime = &RuntimeIdentity{} },
		func(x *Ownership) { x.ResumeExit = &ExitProof{} },
		func(x *Ownership) { x.RetiredAttempts = []UnlaunchedResumeRetirement{{}} },
	} {
		bad := o
		change(&bad)
		if bad.ValidFor(m) {
			t.Fatal("accepted inconsistent ownership")
		}
	}
}

func TestRelinquishRacesClaim(t *testing.T) {
	ctx := t.Context()
	s, root, m := publishedDamageFixture(t)
	other, err := Open(root, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	result := make(chan error, 1)
	go func() { _, err := s.Relinquish(ctx, relinquishRequest(m)); result <- err }()
	_, fresh, claimErr := other.ClaimResume(ctx, m.CheckpointID, m.SHA256(), resumeIdentity(m), m.Compatibility)
	relErr := <-result
	if (relErr == nil) == (claimErr == nil) || fresh != (claimErr == nil) {
		t.Fatalf("claim %v %v, relinquish %v", fresh, claimErr, relErr)
	}
	if fresh {
		if _, err = s.Relinquish(ctx, relinquishRequest(m)); !errors.Is(err, ErrConflict) {
			t.Fatal("late relinquish", err)
		}
	}
}

func TestRelinquishProcessDeath(t *testing.T) {
	for _, boundary := range []string{"owner-temp-synced", "owner-renamed"} {
		t.Run(boundary, func(t *testing.T) {
			ctx := t.Context()
			s, root, m := publishedDamageFixture(t)
			runFaultChild(t, faultChildSpec{root, m, "relinquish", boundary})
			o, err := s.Ownership(ctx, m.CheckpointID, m.SHA256())
			if err != nil || (boundary == "owner-renamed") != (o.Phase == "relinquished") {
				t.Fatal(o.Phase, err)
			}
			r := relinquishRequest(m)
			got, err := s.Relinquish(ctx, r)
			if err != nil || got.Relinquishment == nil || *got.Relinquishment != r || len(faultTemps(t, root)) != 0 {
				t.Fatal("replay", err)
			}
		})
	}
}

func TestRelinquishLostCommit(t *testing.T) {
	ctx := t.Context()
	s, _, m := publishedDamageFixture(t)
	r := relinquishRequest(m)
	for _, label := range []string{"owner-root", "owner-replay-root"} {
		func() {
			defer func() { durableHook = nil }()
			durableHook = func(op durableOp) error {
				if op.Label == label && op.Done {
					return unix.EIO
				}
				return nil
			}
			if got, err := s.Relinquish(ctx, r); !errors.Is(err, unix.EIO) || !reflect.DeepEqual(got, Ownership{}) {
				t.Fatal("unconfirmed result", err)
			}
		}()
	}
	if got, err := s.Relinquish(ctx, r); err != nil || got.Phase != "relinquished" {
		t.Fatal("replay", err)
	}
}

func TestRelinquishRefusesCollectionHistory(t *testing.T) {
	s, root, m := publishedDamageFixture(t)
	r := relinquishRequest(m)
	for _, phase := range []string{"before", "after"} {
		if phase == "after" {
			if _, err := s.Relinquish(t.Context(), r); err != nil {
				t.Fatal(err)
			}
		}
		for _, suffix := range []string{".collection-intent.json", ".collected.json", ".ordinary-collection-intent.json", ".ordinary-collected.json"} {
			path := filepath.Join(root, m.CheckpointID+suffix)
			if err := os.WriteFile(path, []byte("{}\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if o, err := s.Relinquish(t.Context(), r); !errors.Is(err, ErrRecoveryRequired) || o.Phase != "" {
				t.Fatalf("%s %s: %v", phase, suffix, err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
	}
}
