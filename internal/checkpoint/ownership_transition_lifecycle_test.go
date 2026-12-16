package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func transitionLifecycleFixture(t *testing.T) (*Store, string, Manifest, TransitionOwnership, []ResumeRetirementDisposalReference) {
	t.Helper()
	s, root, m, p, r := transitionClaimFixture(t)
	o, _, e := s.ClaimTransitionResume(context.Background(), m.CheckpointID, m.SHA256(), p, r, m.Compatibility)
	if e != nil {
		t.Fatal(e)
	}
	refs := []ResumeRetirementDisposalReference{{Version: 1, OperationID: strings.Repeat("5", 32), RetirementSHA256: o.PriorOwnership.RetiredAttempts[0].SHA256(), ReceiptSHA256: strings.Repeat("6", 64), DisposedAt: o.PriorOwnership.RetiredAttempts[0].RetiredAt.Add(time.Second)}}
	return s, root, m, o, refs
}
func transitionRuntime(m Manifest, o TransitionOwnership) RuntimeIdentity {
	return RuntimeIdentity{OperationID: o.Resume.OperationID, CommandSHA256: o.Resume.CommandSHA256, HostBootID: m.Compatibility.HostBootID, PID: 777, StartTicks: 12, CgroupDevice: 3, CgroupInode: 90}
}
func transitionUnlaunched(m Manifest, o TransitionOwnership) TransitionResumeRetirement {
	return TransitionResumeRetirement{Version: 1, ClaimSHA256: o.ClaimSHA256(), ReceiptSHA256: strings.Repeat("d", 64), QuarantineSHA256: strings.Repeat("e", 64), RetainedDiskMiB: 128, RetiredAt: o.PriorOwnership.RetiredAttempts[0].RetiredAt.Add(2 * time.Second)}
}
func transitionCollectionFixture(t *testing.T, kind string) (*Store, string, Manifest, TransitionOwnership) {
	t.Helper()
	s, root, m, o, refs := transitionLifecycleFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	runtime := transitionRuntime(m, o)
	var e error
	var disposal *ResumeRetirementDisposalReference
	switch kind {
	case "running-exit":
		o, e = s.RecordTransitionRunning(ctx, m.CheckpointID, pin, o.Resume, runtime)
		if e != nil {
			t.Fatal(e)
		}
		fallthrough
	case "unobserved-exit":
		o, e = s.RecordTransitionExit(ctx, m.CheckpointID, pin, o.Resume, ExitProof{Runtime: runtime, ReceiptSHA256: strings.Repeat("f", 64), ExitedAt: m.CreatedAt.Add(6 * time.Second)})
	case "never-launched":
		proof := transitionUnlaunched(m, o)
		o, e = s.RecordTransitionUnlaunchedRetirement(ctx, m.CheckpointID, pin, o.Resume, proof)
		disposal = &ResumeRetirementDisposalReference{Version: 1, OperationID: strings.Repeat("0", 32), RetirementSHA256: proof.SHA256(), ReceiptSHA256: strings.Repeat("d", 64), DisposedAt: proof.RetiredAt.Add(time.Second)}
	default:
		t.Fatal("invalid fixture kind")
	}
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.RetireTransition(ctx, m.CheckpointID, pin, o.Resume, nil, disposal); e == nil {
		t.Fatal("missing prior disposal accepted")
	}
	if kind == "never-launched" {
		if _, e = s.RetireTransition(ctx, m.CheckpointID, pin, o.Resume, refs, nil); e == nil {
			t.Fatal("missing current disposal accepted")
		}
	}
	o, e = s.RetireTransition(ctx, m.CheckpointID, pin, o.Resume, refs, disposal)
	if e != nil || !o.ValidFor(m) {
		t.Fatal("typed retire", e)
	}
	return s, root, m, o
}
func TestTransitionLifecycleTerminalPathsAndImmutableHistory(t *testing.T) {
	for _, kind := range []string{"running-exit", "unobserved-exit", "never-launched"} {
		t.Run(kind, func(t *testing.T) {
			s, root, m, o := transitionCollectionFixture(t, kind)
			ctx := context.Background()
			pin := m.SHA256()
			before := o.ClaimSHA256()
			if kind == "never-launched" && o.ResumeExit != nil {
				t.Fatal("fabricated exit")
			}
			replay, e := s.RetireTransition(ctx, m.CheckpointID, pin, o.Resume, o.PriorDisposals, o.TransitionDisposal)
			if e != nil || replay.SHA256() != o.SHA256() {
				t.Fatal("retire replay", e)
			}
			if _, _, e = s.ClaimTransitionResume(ctx, m.CheckpointID, pin, o.Transition, o.Resume, m.Compatibility); e != nil {
				t.Fatal("same claim fence lookup", e)
			}
			r, e := s.CollectTransition(ctx, m.CheckpointID, pin, o.SHA256())
			if e != nil || !r.Valid() || r.Ownership.ClaimSHA256() != before {
				t.Fatal("collect", e)
			}
			repeated, e := s.CollectTransition(ctx, m.CheckpointID, pin, o.SHA256())
			if e != nil || repeated.CollectedAt != r.CollectedAt {
				t.Fatal("receipt replay", e)
			}
			if _, e = os.Lstat(filepath.Join(root, m.CheckpointID)); !os.IsNotExist(e) {
				t.Fatal("payload remains", e)
			}
			mm, oo, e := s.ReadTransitionOwnershipMetadata(ctx, m.CheckpointID, pin)
			if e != nil || mm.SHA256() != pin || oo.SHA256() != o.SHA256() {
				t.Fatal("lost durable tombstone", e)
			}
			if _, _, e = s.ReadCollectionMetadata(ctx, m.CheckpointID, pin); e == nil {
				t.Fatal("legacy collector accepted v3")
			}
			if _, e = s.Publish(ctx, m, Sources{}); e == nil {
				t.Fatal("republished collected checkpoint")
			}
		})
	}
}
func TestTransitionLifecycleMonotonicIdentityRefusals(t *testing.T) {
	s, root, m, o, refs := transitionLifecycleFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	runtime := transitionRuntime(m, o)
	if _, e := s.CollectTransition(ctx, m.CheckpointID, pin, o.SHA256()); e == nil {
		t.Fatal("collected liveclaim")
	}
	if _, e := s.RetireTransition(ctx, m.CheckpointID, pin, o.Resume, refs, nil); e == nil {
		t.Fatal("retired liveclaim")
	}
	claimed := o
	wrongRetirement := transitionUnlaunched(m, o)
	wrongRetirement.ClaimSHA256 = strings.Repeat("0", 64)
	if _, e := s.RecordTransitionUnlaunchedRetirement(ctx, m.CheckpointID, pin, o.Resume, wrongRetirement); e == nil {
		t.Fatal("foreign claim retirement")
	}
	earlyRetirement := transitionUnlaunched(m, o)
	earlyRetirement.RetiredAt = o.PriorOwnership.SourceExit.ExitedAt
	if _, e := s.RecordTransitionUnlaunchedRetirement(ctx, m.CheckpointID, pin, o.Resume, earlyRetirement); e == nil {
		t.Fatal("retirement predates predecessor")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := s.RecordTransitionRunning(canceled, m.CheckpointID, pin, o.Resume, runtime); !errors.Is(e, context.Canceled) {
		t.Fatal("canceled update", e)
	}
	bad := runtime
	bad.StartTicks = 0
	if _, e := s.RecordTransitionRunning(ctx, m.CheckpointID, pin, o.Resume, bad); e == nil {
		t.Fatal("invalidruntime")
	}
	o, e := s.RecordTransitionRunning(ctx, m.CheckpointID, pin, o.Resume, runtime)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.RecordTransitionUnlaunchedRetirement(ctx, m.CheckpointID, pin, o.Resume, transitionUnlaunched(m, claimed)); e == nil {
		t.Fatal("running classified neverlaunched")
	}
	changed := runtime
	changed.StartTicks++
	if _, e = s.RecordTransitionRunning(ctx, m.CheckpointID, pin, o.Resume, changed); e == nil {
		t.Fatal("different runtime")
	}
	proof := ExitProof{Runtime: changed, ReceiptSHA256: strings.Repeat("e", 64), ExitedAt: m.CreatedAt.Add(5 * time.Second)}
	if _, e = s.RecordTransitionExit(ctx, m.CheckpointID, pin, o.Resume, proof); e == nil {
		t.Fatal("foreign exit")
	}
	proof.Runtime = runtime
	o, e = s.RecordTransitionExit(ctx, m.CheckpointID, pin, o.Resume, proof)
	if e != nil {
		t.Fatal(e)
	}
	replay, e := s.RecordTransitionRunning(ctx, m.CheckpointID, pin, o.Resume, runtime)
	if e != nil || replay.Phase != "transition_exited" {
		t.Fatal("late running regressed exit", e)
	}
	proof.ReceiptSHA256 = strings.Repeat("f", 64)
	if _, e = s.RecordTransitionExit(ctx, m.CheckpointID, pin, o.Resume, proof); e == nil {
		t.Fatal("rewrittenexit")
	}
	if _, e = os.Stat(filepath.Join(root, m.CheckpointID, MemoryFileName)); e != nil {
		t.Fatal("refusal deleted payload", e)
	}
}
func TestTransitionCollectionProcessCrashReplay(t *testing.T) {
	type invocation struct{ Root, ID, Pin, OwnerSHA, Boundary string }
	const envKey = "SHAPEBOX_TRANSITION_COLLECTION_CRASH"
	if raw := os.Getenv(envKey); raw != "" {
		var in invocation
		if json.Unmarshal([]byte(raw), &in) != nil {
			os.Exit(71)
		}
		s, e := Open(in.Root, testOwner())
		if e != nil {
			os.Exit(72)
		}
		_, _ = s.collectTransition(context.Background(), in.ID, in.Pin, in.OwnerSHA, func(stage string) error {
			if stage == in.Boundary {
				os.Exit(77)
			}
			return nil
		})
		os.Exit(73)
	}
	for _, boundary := range []string{"intent-durable", "after-unlink-" + MemoryFileName, "before-rmdir", "directory-absent"} {
		t.Run(boundary, func(t *testing.T) {
			s, root, m, o := transitionCollectionFixture(t, "never-launched")
			s.Close()
			raw, _ := json.Marshal(invocation{root, m.CheckpointID, m.SHA256(), o.SHA256(), boundary})
			cmd := exec.Command(os.Args[0], "-test.run=^TestTransitionCollectionProcessCrashReplay$")
			cmd.Env = append(os.Environ(), envKey+"="+string(raw))
			output, e := cmd.CombinedOutput()
			var ex *exec.ExitError
			if !errors.As(e, &ex) || ex.ExitCode() != 77 {
				t.Fatalf("wrong crash %v %s", e, output)
			}
			s, e = Open(root, testOwner())
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			if _, done, e := s.ReadTransitionCollectionMetadata(context.Background(), m.CheckpointID, m.SHA256()); e != nil || done {
				t.Fatal("premature complete", e)
			}
			_, metadata, e := s.ReadTransitionOwnershipMetadata(context.Background(), m.CheckpointID, m.SHA256())
			if e != nil || metadata.SHA256() != o.SHA256() {
				t.Fatal("lost partialcollection proof", e)
			}
			if _, e = s.CollectTransition(context.Background(), m.CheckpointID, m.SHA256(), strings.Repeat("f", 64)); e == nil {
				t.Fatal("differentintent repair")
			}
			receipt, e := s.CollectTransition(context.Background(), m.CheckpointID, m.SHA256(), o.SHA256())
			if e != nil || !receipt.Valid() {
				t.Fatal("crash repair", e)
			}
		})
	}
}
func TestTransitionCollectionSubstitutionAndCancellation(t *testing.T) {
	for _, kind := range []string{"file", "directory", "unknown", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			s, root, m, o := transitionCollectionFixture(t, "running-exit")
			ctx := context.Background()
			stop := errors.New("pause")
			if _, e := s.collectTransition(ctx, m.CheckpointID, m.SHA256(), o.SHA256(), func(stage string) error {
				if stage == "intent-durable" {
					return stop
				}
				return nil
			}); !errors.Is(e, stop) {
				t.Fatal(e)
			}
			path := filepath.Join(root, m.CheckpointID)
			switch kind {
			case "file":
				b, e := os.ReadFile(filepath.Join(path, StateFileName))
				if e != nil {
					t.Fatal(e)
				}
				if e = os.Rename(filepath.Join(path, StateFileName), filepath.Join(root, "saved-state")); e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(filepath.Join(path, StateFileName), b, 0600); e != nil {
					t.Fatal(e)
				}
			case "directory":
				if e := os.Rename(path, path+"-retained"); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(path, 0700); e != nil {
					t.Fatal(e)
				}
			case "unknown":
				if e := os.WriteFile(filepath.Join(path, "foreign"), []byte("keep"), 0600); e != nil {
					t.Fatal(e)
				}
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, e := s.CollectTransition(ctx, m.CheckpointID, m.SHA256(), o.SHA256()); e == nil {
				t.Fatal("unsafecollection")
			}
			if _, e := os.Stat(path); e != nil {
				t.Fatal("removed replaced or uncertain directory", e)
			}
		})
	}
}

func TestTransitionMetadataDoesNotTreatMissingPayloadAsReadiness(t *testing.T) {
	s, root, m, o, _ := transitionLifecycleFixture(t)
	ctx := context.Background()
	if e := os.Remove(filepath.Join(root, m.CheckpointID, MemoryFileName)); e != nil {
		t.Fatal(e)
	}
	mm, held, e := s.ReadTransitionOwnershipMetadata(ctx, m.CheckpointID, m.SHA256())
	if e != nil || mm.SHA256() != m.SHA256() || held.SHA256() != o.SHA256() {
		t.Fatal("lost metadata after payload damage", e)
	}
	if _, _, e = s.ClaimTransitionResume(ctx, m.CheckpointID, m.SHA256(), o.Transition, o.Resume, m.Compatibility); e == nil {
		t.Fatal("damaged checkpoint ready")
	}
	if _, e = s.CollectTransition(ctx, m.CheckpointID, m.SHA256(), o.SHA256()); e == nil {
		t.Fatal("absence substituted for authorized intent")
	}
}

// An open payload descriptor can outlive its checkpoint name. A replacement
// must stop both deletion through that descriptor and issuance of a receipt.
func TestTransitionCollectionDirectoryReplacement(t *testing.T) {
	stages := []string{"before-rmdir", "directory-absent"}
	for _, name := range collectionNames {
		stages = append(stages, "before-unlink-"+name)
	}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			s, root, m, o := transitionCollectionFixture(t, "running-exit")
			id, pin, owner := m.CheckpointID, m.SHA256(), o.SHA256()
			dir := filepath.Join(root, id)
			var before []treeEntry
			got, err := s.collectTransition(t.Context(), id, pin, owner, func(at string) error {
				if at != stage {
					return nil
				}
				if at != "directory-absent" {
					if err := os.Rename(dir, dir+".original"); err != nil {
						return err
					}
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					return err
				}
				before = storeTree(t, root)
				return nil
			})
			if before == nil || !errors.Is(err, ErrRecoveryRequired) || got.Valid() {
				t.Fatal("expected refusal after directory replacement", err)
			}
			if !equalTrees(before, storeTree(t, root)) {
				t.Fatal("collection modified the store after directory replacement")
			}
		})
	}
}

func TestTransitionCollectionReplacementAfterReceiptSync(t *testing.T) {
	s, root, m, o := transitionCollectionFixture(t, "running-exit")
	id := m.CheckpointID
	replaced := false
	defer func() { faultBoundary = nil }()
	faultBoundary = func(name string) {
		if name == "metadata-temp-synced:"+id+".collected.json" {
			if err := os.Mkdir(filepath.Join(root, id), 0700); err != nil {
				t.Fatal(err)
			}
			replaced = true
		}
	}
	got, err := s.CollectTransition(t.Context(), id, m.SHA256(), o.SHA256())
	if !replaced || !errors.Is(err, ErrRecoveryRequired) || got.Valid() {
		t.Fatal("expected refusal before receipt link", err)
	}
	if _, err := os.Lstat(filepath.Join(root, id+".collected.json")); !os.IsNotExist(err) {
		t.Fatal("published receipt with replacement present", err)
	}
	if info, err := os.Lstat(filepath.Join(root, id)); err != nil || !info.IsDir() {
		t.Fatal("lost replacement", err)
	}
}
