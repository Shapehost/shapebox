//go:build linux

package hostruntime

// SEC-15 part 4: replay across a helper restart of the grant families that
// had no restart-replay test after part 3: the checkpoint executions outside
// the preparation families, snapshot export, publication-restore abort, reboot
// inventory preparation and prepared retirement, reboot collection and
// qualification provenance acceptance. Warm file-stream lookup and release are
// one-shot in the guest (internal/guestfilestream sec15_replay_linux_test.go).
//
// The restart model is the one of parts 1 to 3: the old manager or fleet is
// closed and its flocks released, and the replay goes to a new one that
// shares only the profile, the owner workspaces and the fleet directory
// (restartedHelper, restartedCheckpointFleet). Recovery executors that keep
// no helper memory (reboot retirement and collection) are a restarted helper
// on every call. Each replay compares every path under the affected roots
// (type, mode, size and SHA-256) before and after.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/snapshotexport"
)

// sec15ReplayUnchanged runs replay twice and requires the recorded result
// (want) each time, no journal create, write, rename or unlink, and no change
// under roots.
func sec15ReplayUnchanged(t *testing.T, what string, roots []string, want string, replay func() (string, error)) {
	t.Helper()
	before := sec15TreeDigest(t, roots...)
	for i := 0; i < 2; i++ {
		trace, stop := durableTrace(t, nil)
		got, e := replay()
		stop()
		if e != nil || got != want {
			t.Fatalf("%s replay %d: %v (result changed: %v)", what, i, e, got != want)
		}
		noJournalWrites(t, *trace, what+" replay")
	}
	requireSameTree(t, what+" replay", before, sec15TreeDigest(t, roots...))
}

// sec15RefusedUnchanged requires refuse to fail and to change nothing under
// roots.
func sec15RefusedUnchanged(t *testing.T, what string, roots []string, refuse func() error) {
	t.Helper()
	before := sec15TreeDigest(t, roots...)
	if e := refuse(); e == nil {
		t.Fatal(what, "accepted")
	}
	requireSameTree(t, what, before, sec15TreeDigest(t, roots...))
}

// liveRestart restarts the helper of m; the guest (if any) survives the
// restart, as in the live variants of part 1.
func liveRestart(t *testing.T, m *PersistentManager) *PersistentManager {
	t.Helper()
	m.mu.Lock()
	session := m.session
	m.mu.Unlock()
	return restartedHelper(t, m, true, session)
}

// Checkpoint executions are journaled in the owner workspace: the intent is
// durable before the first destructive step and the completion record makes
// the operation one-shot. A restarted helper answers an identical execution
// grant with the recorded result and writes nothing. After a crash before the
// completion record, the replay finishes the same operation once, and the next
// replay writes nothing. The grant that the operation consumed (for abort,
// the resume it fenced) is refused after the restart.
func TestSEC15CheckpointExecutionReplayAcrossHelperRestart(t *testing.T) {
	ctx := context.Background()
	t.Run("collect-and-cleanup", func(t *testing.T) {
		m, c, sentinel := checkpointCollectArtifactsFixture(t)
		first, e := m.CollectCheckpoint(ctx, c)
		if e != nil || !first.ValidFor(c) {
			t.Fatal("collect", e)
		}
		n := liveRestart(t, m)
		roots := []string{n.p.Workspace}
		sec15ReplayUnchanged(t, "collect", roots, snapshotHash(first), func() (string, error) {
			r, e := n.CollectCheckpoint(ctx, c)
			return snapshotHash(r), e
		})
		n = liveRestart(t, n)
		got, found, e := n.LookupCheckpointCollect(ctx, c)
		if e != nil || !found || snapshotHash(got) != snapshotHash(first) {
			t.Fatal("collect lookup after restart", found, e)
		}
		// Cleanup of the whole machine, as in
		// TestCheckpointCollectFinalCleanupDrainRequiresCompletedCollectionPairs.
		n.session = nil
		n.active = PersistentStatus{State: "suspended"}
		if e = os.RemoveAll(filepath.Dir(sentinel)); e != nil {
			t.Fatal(e)
		}
		old, e := readPersistentPrepared(n.p.Workspace, c.Resume.Command.Identity.OperationID)
		if e != nil {
			t.Fatal(e)
		}
		old.OperationID = c.DiskOwnerOperationID
		old.CommandSHA256 = c.Target.Manifest.Source.StartCommandSHA256
		if e = writePersistentPrepared(n.p.Workspace, old); e != nil {
			t.Fatal(e)
		}
		started := observationFixture()
		started.OperationID = c.Target.Manifest.Source.StartOperationID
		started.CommandSHA256 = c.Target.Manifest.Source.StartCommandSHA256
		started.ProfileSHA256 = c.ProfileSHA256
		started.RuntimeProfile = &c.Target.Manifest.Resources
		started.RuntimeProfileSHA256 = c.Target.Manifest.Resources.SHA256()
		started.StartedAt = c.Target.Manifest.CreatedAt
		persistent, e := checkpointDirectory(n.p.Workspace, "persistent")
		if e != nil {
			t.Fatal(e)
		}
		if e = writeExclusive(persistent, started.OperationID+".started.json", started); e != nil {
			t.Fatal(e)
		}
		cleanup := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("9", 32), MachineID: c.MachineID, NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGenerationSHA256, StartOperationID: c.Resume.Command.Identity.OperationID, StartCommandSHA256: c.Resume.Command.SHA256(), DiskOwnerOperationID: c.DiskOwnerOperationID, ProfileSHA256: c.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: c.Successor.Manifest.CheckpointID, ManifestSHA256: c.Successor.Manifest.SHA256()}, {CheckpointID: c.Target.Manifest.CheckpointID, ManifestSHA256: c.Target.Manifest.SHA256()}}}
		cleaned, e := n.CleanupCheckpoint(ctx, cleanup)
		if e != nil || !cleaned.ValidFor(cleanup) {
			t.Fatal("cleanup", e)
		}
		r := restartedHelper(t, n, false, nil)
		sec15ReplayUnchanged(t, "cleanup", roots, snapshotHash(cleaned), func() (string, error) {
			x, e := r.CleanupCheckpoint(ctx, cleanup)
			return snapshotHash(x), e
		})
		// The collection consumed before the cleanup still answers with its
		// recorded result, or is refused, and changes nothing either way.
		r = restartedHelper(t, r, false, nil)
		before := sec15TreeDigest(t, roots...)
		if x, e := r.CollectCheckpoint(ctx, c); e == nil && snapshotHash(x) != snapshotHash(first) {
			t.Fatal("collect replay after cleanup returned another result")
		}
		requireSameTree(t, "collect replay after cleanup", before, sec15TreeDigest(t, roots...))
	})
	t.Run("abort", func(t *testing.T) {
		for _, crash := range []bool{false, true} {
			t.Run(map[bool]string{false: "completed", true: "crash-before-aborted-record"}[crash], func(t *testing.T) {
				m, c := prelaunchManagerFixture(t)
				observe := func(context.Context, Profile) (checkpoint.Compatibility, error) {
					return c.Resume.CurrentCompatibility, nil
				}
				first, e := m.abortCheckpoint(ctx, c, observe)
				if e != nil || !first.ValidFor(c) {
					t.Fatal("abort", e)
				}
				roots := []string{m.p.Workspace}
				n := liveRestart(t, m)
				if crash {
					if e = os.Remove(filepath.Join(n.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".aborted.json")); e != nil {
						t.Fatal(e)
					}
					if first, e = n.abortCheckpoint(ctx, c, observe); e != nil || !first.ValidFor(c) {
						t.Fatal("abort after the crash", e)
					}
					n = liveRestart(t, n)
				}
				sec15ReplayUnchanged(t, "abort", roots, snapshotHash(first), func() (string, error) {
					r, e := n.abortCheckpoint(ctx, c, observe)
					return snapshotHash(r), e
				})
				n = liveRestart(t, n)
				// The projection refuses the resume first (it holds the abort),
				// so the refusal below does not show that the durable abort
				// fence survived the restart. Check that fence itself (R08).
				before := sec15TreeDigest(t, roots...)
				if e = checkpointResumeFence(filepath.Join(n.p.Workspace, "persistent-checkpoints"), c.Resume.Identity.OperationID); e != ErrRecoveryRequired {
					t.Fatal("abort intent did not fence the resume after the restart", e)
				}
				requireSameTree(t, "abort fence after restart", before, sec15TreeDigest(t, roots...))
				sec15RefusedUnchanged(t, "fenced resume after restart", roots, func() error {
					_, e := n.Resume(ctx, c.Resume)
					return e
				})
			})
		}
	})
	t.Run("transition-cleanup", func(t *testing.T) {
		m, c := transitionFullCleanupFixture(t)
		first, e := m.CleanupTransitionCheckpoint(ctx, c)
		if e != nil || !first.ValidFor(c) {
			t.Fatal("transition cleanup", e)
		}
		n := restartedHelper(t, m, false, nil)
		sec15ReplayUnchanged(t, "transition cleanup", []string{n.p.Workspace}, snapshotHash(first), func() (string, error) {
			r, e := n.CleanupTransitionCheckpoint(ctx, c)
			return snapshotHash(r), e
		})
	})
	t.Run("transition-collect", func(t *testing.T) {
		m, r, _ := transitionExecutionOnDiskFixture(t, true)
		successor, o := writeTransitionSuccessor(t, m, r)
		graph, e := readCheckpointAccountingProjection(ctx, m.p)
		if e != nil {
			t.Fatal(e)
		}
		refs, complete := checkpointOwnerDisposalRefs(graph, o.PriorOwnership)
		if !complete {
			t.Fatal("missing old disposal")
		}
		c := TransitionCollectCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: r, ExpectedOwnership: o, Successor: successor, PriorDisposals: refs, IssuedAt: successor.Command.IssuedAt.Add(4 * time.Second)}
		m.releaseLock()
		first, e := m.CollectTransitionCheckpoint(ctx, c)
		if e != nil || !first.ValidFor(c) {
			t.Fatal("transition collect", e)
		}
		n := restartedHelper(t, m, false, nil)
		sec15ReplayUnchanged(t, "transition collect", []string{n.p.Workspace}, first.SHA256(), func() (string, error) {
			x, e := n.CollectTransitionCheckpoint(ctx, c)
			return x.SHA256(), e
		})
	})
	t.Run("cold-disposal", func(t *testing.T) {
		for _, crash := range []bool{false, true} {
			t.Run(map[bool]string{false: "completed", true: "crash-before-source-receipt"}[crash], func(t *testing.T) {
				f, c, _ := coldAllocatedFixture(t)
				first, e := f.disposeCheckpointCold(ctx, c, disposalObserve(c))
				if e != nil || !first.ValidFor(c) {
					t.Fatal("cold disposal", e)
				}
				roots := []string{f.p.Workspace, f.dir}
				n := restartedCheckpointFleet(t, f)
				if crash {
					source := filepath.Join(n.dir, c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID)
					if e = os.Remove(filepath.Join(source, "persistent-checkpoints", c.Cold.Identity.OperationID+".cold-disposed.json")); e != nil {
						t.Fatal(e)
					}
					again, e := n.disposeCheckpointCold(ctx, c, disposalObserve(c))
					if e != nil || snapshotHash(again) != snapshotHash(first) {
						t.Fatal("crashed cold disposal not finished with the recorded result", e)
					}
					n = restartedCheckpointFleet(t, n)
				}
				sec15ReplayUnchanged(t, "cold disposal", roots, snapshotHash(first), func() (string, error) {
					r, e := n.disposeCheckpointCold(ctx, c, disposalObserve(c))
					return snapshotHash(r), e
				})
			})
		}
	})
	// Cold recovery itself: the launch needs a VM, so, as in
	// TestColdRecoveryReplayIsMarked (CKP-100), the fixture writes the
	// target's completed receipt and the first call publishes the source
	// receipt. A restarted fleet then answers the identical command with the
	// recorded result and writes nothing.
	t.Run("cold-recovery", func(t *testing.T) {
		f, c, p := coldAllocatedFixture(t)
		result := ckp100CompletedColdWinner(t, p, c.Cold)
		if first, e := f.ColdRecoverCheckpoint(ctx, c.Cold); e != nil || snapshotHash(first) != snapshotHash(result) {
			t.Fatal("cold recovery", e)
		}
		roots := []string{f.p.Workspace, f.dir}
		n := restartedCheckpointFleet(t, f)
		sec15ReplayUnchanged(t, "cold recovery", roots, snapshotHash(result), func() (string, error) {
			r, e := n.ColdRecoverCheckpoint(ctx, c.Cold)
			return snapshotHash(r), e
		})
	})
	t.Run("cold-launch-recovery", func(t *testing.T) {
		f, c, _, _, _ := coldLaunchedFixture(t)
		first, e := f.recoverCheckpointColdLaunch(ctx, c, noColdLaunchResources, noColdLaunchResources)
		if e != nil || !first.ValidFor(c) {
			t.Fatal("launch recovery", e)
		}
		roots := []string{f.p.Workspace, f.dir}
		n := restartedCheckpointFleet(t, f)
		sec15ReplayUnchanged(t, "launch recovery", roots, snapshotHash(first), func() (string, error) {
			r, e := n.recoverCheckpointColdLaunch(ctx, c, noColdLaunchResources, noColdLaunchResources)
			return snapshotHash(r), e
		})
		n = restartedCheckpointFleet(t, n)
		sec15RefusedUnchanged(t, "cold recovery replay after launch recovery", roots, func() error {
			_, e := n.ColdRecoverCheckpoint(ctx, c.Cold)
			return e
		})
	})
	t.Run("cold-contained-recovery", func(t *testing.T) {
		f, c, _, _, _ := coldContainedFixture(t)
		first, e := f.recoverCheckpointColdContained(ctx, c, noContainedResources, recordedContainedDrain)
		if e != nil || !first.ValidFor(c) {
			t.Fatal("contained recovery", e)
		}
		roots := []string{f.p.Workspace, f.dir}
		n := restartedCheckpointFleet(t, f)
		sec15ReplayUnchanged(t, "contained recovery", roots, snapshotHash(first), func() (string, error) {
			r, e := n.recoverCheckpointColdContained(ctx, c, noContainedResources, recordedContainedDrain)
			return snapshotHash(r), e
		})
		n = restartedCheckpointFleet(t, n)
		sec15RefusedUnchanged(t, "cold recovery replay after contained recovery", roots, func() error {
			_, e := n.ColdRecoverCheckpoint(ctx, c.Cold)
			return e
		})
	})
}

// Snapshot export: begin and release are journaled in the fleet workspace
// (preparing, prepared, closing, released), and a read only reads the
// recorded pair. A restarted helper answers an identical begin with the
// prepared status, an identical read with the same bytes and an identical
// release with the released status, and writes nothing. Once released, a
// replayed begin or read grant is refused, and so is a release with another
// decision.
func TestSEC15SnapshotExportGrantReplayAcrossHelperRestart(t *testing.T) {
	ctx := context.Background()
	dir, owner, record := snapshotPairFixture(t)
	workspace := filepath.Dir(dir)
	fleetProfile := Profile{Workspace: workspace}
	record.Command.QualifiedProfileSHA256 = profileHash(fleetProfile)
	record.Manifest.Command = record.Command
	if err := publishSnapshotPairWithClone(ctx, dir, owner, record, snapshotCopyClone); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".intent.json", ".ready.json"} {
		if err := snapshotWrite(dir, record.Command.SnapshotID+suffix, record); err != nil {
			t.Fatal(err)
		}
	}
	fleetDir := filepath.Join(workspace, "fleet")
	if err := os.Mkdir(fleetDir, 0700); err != nil {
		t.Fatal(err)
	}
	restart := func() *PersistentFleet {
		return &PersistentFleet{p: fleetProfile, dir: fleetDir, limits: FleetLimits{DiskMiB: 41}}
	}
	m := record.Manifest
	c := exportTestCommand()
	c.SnapshotID = record.Command.SnapshotID
	c.ProjectID = record.Command.ProjectID
	c.NodeID = record.Command.SourceNodeID
	c.NodeGenerationSHA256 = record.Command.SourceNodeGenerationSHA256
	c.QualifiedProfileSHA256 = record.Command.QualifiedProfileSHA256
	c.SnapshotManifestSHA256 = m.SHA256()
	c.Source = snapshotexport.SourceSpec{ProjectID: c.ProjectID, SnapshotID: c.SnapshotID, SourceManifestSHA256: c.SnapshotManifestSHA256, Root: snapshotexport.DiskSpec{Bytes: m.Root.Bytes, SHA256: m.Root.SHA256}, Data: snapshotexport.DiskSpec{Bytes: m.Data.Bytes, SHA256: m.Data.SHA256}}
	prepared, err := restart().BeginSnapshotExport(ctx, c)
	if err != nil || prepared.State != "prepared" {
		t.Fatal("begin", prepared, err)
	}
	roots := []string{workspace}
	sec15ReplayUnchanged(t, "export begin", roots, snapshotHash(prepared), func() (string, error) {
		s, e := restart().BeginSnapshotExport(ctx, c)
		return snapshotHash(s), e
	})
	before := sec15TreeDigest(t, roots...)
	for i := 0; i < 2; i++ {
		chunk, e := restart().AcquireSnapshotExportChunk(ctx, c, "root", 0)
		if e != nil {
			t.Fatal("read replay", i, e)
		}
		same := chunk.SHA256 == m.Root.SHA256 && int64(len(chunk.Bytes)) == m.Root.Bytes
		chunk.Close()
		if !same {
			t.Fatal("read replay returned other bytes", i)
		}
	}
	requireSameTree(t, "export read replay", before, sec15TreeDigest(t, roots...))
	decision := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	released, err := restart().ReleaseSnapshotExport(ctx, c, decision)
	if err != nil || released.State != "released" {
		t.Fatal("release", released, err)
	}
	sec15ReplayUnchanged(t, "export release", roots, snapshotHash(released), func() (string, error) {
		s, e := restart().ReleaseSnapshotExport(ctx, c, decision)
		return snapshotHash(s), e
	})
	verified := decision
	verified.Outcome, verified.ManifestSHA256 = "verified", strings.Repeat("9", 64)
	sec15RefusedUnchanged(t, "release with another decision", roots, func() error {
		_, e := restart().ReleaseSnapshotExport(ctx, c, verified)
		return e
	})
	sec15RefusedUnchanged(t, "begin replay after release", roots, func() error {
		_, e := restart().BeginSnapshotExport(ctx, c)
		return e
	})
	sec15RefusedUnchanged(t, "read replay after release", roots, func() error {
		chunk, e := restart().AcquireSnapshotExportChunk(ctx, c, "root", 0)
		if e == nil {
			chunk.Close()
		}
		return e
	})
}

// Publication-restore abort: the closing record is durable before the import
// pair is removed and the receipt makes the abort one-shot. A restarted
// helper answers an identical abort with the recorded receipt and changes
// nothing; the write, seal and start grants of the aborted restore are
// refused after the restart, and so is an abort with another operation id.
// A crash between the closing record and the receipt is
// TestPublicationImportAbortPartialUnlinkRecoveryAndEmptyUnsealedAllocation.
func TestSEC15PublicationRestoreAbortGrantReplayAcrossHelperRestart(t *testing.T) {
	f, m, s, a, b := importTestPair(t)
	ctx := context.Background()
	if e := f.WritePublicationRestoreChunk(ctx, s, "root", 0, a); e != nil {
		t.Fatal(e)
	}
	abort := importTestAbort(s)
	first, e := f.AbortPublicationRestore(ctx, abort)
	if e != nil || !first.ValidFor(abort) {
		t.Fatal("abort", e)
	}
	restarted := func() *PersistentFleet {
		return &PersistentFleet{p: f.p, dir: f.dir, limits: f.limits, managers: map[string]*PersistentManager{s.Restore.OperationID: {p: m.p}}}
	}
	roots := []string{f.p.Workspace}
	sec15ReplayUnchanged(t, "publication abort", roots, snapshotHash(first), func() (string, error) {
		r, e := restarted().AbortPublicationRestore(ctx, abort)
		return snapshotHash(r), e
	})
	for _, w := range []struct {
		role string
		data []byte
	}{{"root", a}, {"data", b}} {
		sec15RefusedUnchanged(t, "write replay after abort", roots, func() error {
			return restarted().WritePublicationRestoreChunk(ctx, s, w.role, 0, w.data)
		})
	}
	sec15RefusedUnchanged(t, "seal replay after abort", roots, func() error {
		_, e := restarted().SealPublicationRestore(ctx, s)
		return e
	})
	sec15RefusedUnchanged(t, "start replay after abort", roots, func() error {
		_, e := restarted().StartPublicationRestore(ctx, s)
		return e
	})
	other := abort
	other.AbortOperationID = strings.Repeat("8", 32)
	before := sec15TreeDigest(t, roots...)
	if _, e = restarted().AbortPublicationRestore(ctx, other); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("abort with another operation id", e)
	}
	requireSameTree(t, "abort with another operation id", before, sec15TreeDigest(t, roots...))
}

// Reboot inventory preparation is an in-memory session (the manager holds
// the retained locks and a random nonce), and the prepared-retirement grant
// binds the envelope, so the nonce. A restarted helper (a new manager) has no
// session: the commit prepared before the restart is refused and the registry
// stays empty. The identical preparation grant replayed inside its window
// yields another nonce, which the old commit grant cannot bind. Once the
// retirement is recorded, a replayed preparation on another restarted helper
// leads at most to the recorded receipt, and the registry is unchanged.
func TestSEC15RebootPreparationGrantReplayAcrossHelperRestart(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned recovery journal requires root")
	}
	ctx := context.Background()
	fixture := rebootCrashFixture(t)
	in, p := fixture.Execution, fixture.Policy
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	p.PublicKey = signer.PublicKey()
	in.Grant, e = signer.SignRebootPreparation(in.Command.SHA256For(in.Graph), p.NodeID, fixture.Observation.SHA256, in.Command.OperationID, time.Now().UTC(), in.Command.Registration.ExpiresAt)
	if e != nil {
		t.Fatal(e)
	}
	observe := func(context.Context) (GenerationObservation, error) { return fixture.Observation, nil }
	commitGrant := func(r RebootPreparation) executiongrant.Grant {
		g, e := signer.SignCheckpoint(executiongrant.RebootPreparedRetirementScope, r.SHA256(), p.NodeID, r.CurrentGenerationSHA256, in.Command.OperationID, time.Now().UTC(), r.ExpiresAt)
		if e != nil {
			t.Fatal(e)
		}
		return g
	}
	registry := []string{p.StateDirectory}
	empty := sec15TreeDigest(t, registry...)
	old := NewRebootPreparationManager(ctx, p, observe)
	prepared, e := old.Prepare(ctx, in)
	if e != nil {
		t.Fatal("prepare", e)
	}
	oldCommit := commitGrant(prepared)
	old.Close()

	n := NewRebootPreparationManager(ctx, p, observe)
	defer n.Close()
	if _, e = n.Commit(ctx, RebootPreparedCommit{prepared, oldCommit}); e == nil {
		t.Fatal("commit prepared before the restart accepted")
	}
	requireSameTree(t, "commit after restart", empty, sec15TreeDigest(t, registry...))
	again, e := n.Prepare(ctx, in)
	if e != nil {
		t.Fatal("replayed preparation", e)
	}
	if again.Nonce == prepared.Nonce || again.SHA256() == prepared.SHA256() {
		t.Fatal("replayed preparation reused the nonce")
	}
	for name, c := range map[string]RebootPreparedCommit{"old envelope": {prepared, oldCommit}, "new envelope": {again, oldCommit}} {
		if _, e = n.Commit(ctx, c); e == nil {
			t.Fatal("old commit grant accepted with the", name)
		}
	}
	// A preparation grant is not a commit grant.
	if _, e = n.Commit(ctx, RebootPreparedCommit{again, in.Grant}); e == nil {
		t.Fatal("preparation grant accepted as a commit")
	}
	requireSameTree(t, "refused commits", empty, sec15TreeDigest(t, registry...))
	result, e := n.Commit(ctx, RebootPreparedCommit{again, commitGrant(again)})
	if e != nil || !result.ValidFor(in.Command, in.Graph) {
		t.Fatal("fresh commit", e)
	}
	n.Close()

	recorded := sec15TreeDigest(t, registry...)
	o := NewRebootPreparationManager(ctx, p, observe)
	defer o.Close()
	if third, e := o.Prepare(ctx, in); e == nil && third.Nonce != "" {
		if third.Nonce == again.Nonce {
			t.Fatal("preparation after the retirement reused the nonce")
		}
		if replay, e := o.Commit(ctx, RebootPreparedCommit{third, commitGrant(third)}); e == nil && !sameJSON(t, result, replay) {
			t.Fatal("replayed preparation after the retirement returned another result")
		}
	}
	requireSameTree(t, "replayed preparation after the retirement", recorded, sec15TreeDigest(t, registry...))
	graph, e := InspectRecoveryInventory(ctx, recoveryInventoryFromCommand(in.Command, in.Graph))
	if e != nil || graph.SHA256() != in.Graph.SHA256() {
		t.Fatal("retained root changed", e)
	}
}

// Reboot collection keeps no helper memory, so every call is a restarted
// helper; process death at every durable boundary is
// TestRebootCollectionCrashReplayAtEveryDurableBoundary. Here: an identical
// replay returns the recorded receipt and changes nothing in the registry or
// the root. The same grant once expired, the same grant on a later boot, and a
// grant of another reboot family for the same authority are refused with
// nothing changed.
func TestSEC15RebootCollectionGrantReplayAcrossHelperRestart(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned recovery journal requires root")
	}
	f := newRebootCollectionFixture(t)
	first, e := f.run(nil)
	if e != nil {
		t.Fatal(e)
	}
	f.assertCollected(t, first)
	roots := []string{f.Policy.StateDirectory, f.root()}
	want := snapshotHash(first)
	sec15ReplayUnchanged(t, "reboot collection", roots, want, func() (string, error) {
		r, e := CollectRegisteredRoot(context.Background(), f.Policy, f.Execution, f.observe)
		return snapshotHash(r), e
	})
	signer, e := executiongrant.NewSigner(f.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	expired := f
	expired.Execution.Grant, e = signer.SignCheckpoint(executiongrant.RebootCollectionScope, f.Execution.Authority.SHA256(), f.Policy.NodeID, f.Observation.SHA256, f.Execution.Command.OperationID, now.Add(-time.Minute), now.Add(-time.Second))
	if e != nil {
		t.Fatal(e)
	}
	sec15RefusedUnchanged(t, "expired collection replay", roots, func() error { _, e := expired.run(nil); return e })
	later := f
	second := f.Observation.Generation
	second.BootID = "21234567-89ab-cdef-0123-456789abcdef"
	later.Observation = GenerationObservation{Version: 1, Scope: "generation_observation", Generation: second, SHA256: second.hash()}
	sec15RefusedUnchanged(t, "collection replay on a later boot", roots, func() error { _, e := later.run(nil); return e })
	for _, scope := range []string{executiongrant.RebootRetirementScope, executiongrant.RebootPreparedRetirementScope, executiongrant.CheckpointCollectScope} {
		cross := f
		cross.Execution.Grant, e = signer.SignCheckpoint(scope, f.Execution.Authority.SHA256(), f.Policy.NodeID, f.Observation.SHA256, f.Execution.Command.OperationID, now, now.Add(20*time.Second))
		if e != nil {
			t.Fatal(e)
		}
		sec15RefusedUnchanged(t, scope+" grant for the collection", roots, func() error { _, e := cross.run(nil); return e })
	}
}

// Qualification provenance acceptance is one immutable record per challenge
// in the qualification workspace. A restarted helper answers an identical
// acceptance with the recorded record and writes nothing; the same grant once
// expired is refused before the record is read, and an acceptance with
// another epoch for the same capture is refused.
func TestSEC15QualificationProvenanceGrantReplayAcrossHelperRestart(t *testing.T) {
	f, p, c, s := provenanceAcceptanceFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	g, e := s.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, now, now.Add(2*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	first, e := f.AcceptQualificationProvenance(ctx, c, g, s.PublicKey())
	if e != nil || !first.ValidFor(p, s.PublicKey()) {
		t.Fatal("accept", e)
	}
	restarted := func() *PersistentFleet {
		return &PersistentFleet{p: f.p, qualification: &qualificationLane{profile: f.qualification.profile}}
	}
	roots := []string{f.p.Workspace, f.qualification.profile.Workspace}
	sec15ReplayUnchanged(t, "provenance acceptance", roots, snapshotHash(first), func() (string, error) {
		r, e := restarted().AcceptQualificationProvenance(ctx, c, g, s.PublicKey())
		return snapshotHash(r), e
	})
	time.Sleep(time.Until(g.Payload.ExpiresAt) + 10*time.Millisecond)
	before := sec15TreeDigest(t, roots...)
	if _, e = restarted().AcceptQualificationProvenance(ctx, c, g, s.PublicKey()); !errors.Is(e, ErrInvalid) {
		t.Fatal("expired acceptance replay", e)
	}
	requireSameTree(t, "expired acceptance replay", before, sec15TreeDigest(t, roots...))
	next := c
	next.Epoch++
	now = time.Now().UTC()
	g2, e := s.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, next.SHA256(), next.NodeID, next.GenerationSHA256, next.ChallengeID, now, now.Add(20*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	sec15RefusedUnchanged(t, "acceptance with another epoch", roots, func() error {
		_, e := restarted().AcceptQualificationProvenance(ctx, next, g2, s.PublicKey())
		return e
	})
}
