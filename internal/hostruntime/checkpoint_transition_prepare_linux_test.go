//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// This materializes synthetic historical captures, local qualification journals,
// signed acceptances and actual workspace/payload identities before command
// hashes are formed. The generation observer remains explicitly injected: it
// proves retained session mechanics, not a real host qualification or VM boot.
func transitionProtectedPreparationFixture(t *testing.T) (*PersistentFleet, TransitionResumeCommand, string, qualificationProvenanceObserver) {
	return transitionProtectedPreparationDecoratedFixture(t, nil)
}

func transitionProtectedPreparationDecoratedFixture(t *testing.T, decorate func(*CheckpointTransitionEvidence)) (*PersistentFleet, TransitionResumeCommand, string, qualificationProvenanceObserver) {
	t.Helper()
	f, c, public, observe, _ := transitionProtectedPreparationSignedFixture(t, decorate)
	return f, c, public, observe
}

// transitionProtectedPreparationSignedFixture also returns the acceptance
// issuer, for tests that add further signed captures.
func transitionProtectedPreparationSignedFixture(t *testing.T, decorate func(*CheckpointTransitionEvidence)) (*PersistentFleet, TransitionResumeCommand, string, qualificationProvenanceObserver, *executiongrant.Signer) {
	t.Helper()
	return transitionProtectedPreparationSignedFixtureWith(t, checkpointFixtureOptions{}, decorate)
}

// transitionProtectedPreparationSignedFixtureWith passes fixture options (for
// example a real boot profile) to the on-disk transition fixture.
func transitionProtectedPreparationSignedFixtureWith(t *testing.T, opts checkpointFixtureOptions, decorate func(*CheckpointTransitionEvidence)) (*PersistentFleet, TransitionResumeCommand, string, qualificationProvenanceObserver, *executiongrant.Signer) {
	t.Helper()
	var root, lane Profile
	var target QualificationProvenance
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	m, result, _ := transitionExecutionOnDiskFixtureWith(t, opts, func(p Profile, evidence *CheckpointTransitionEvidence, created time.Time, nodeID string) {
		if decorate != nil {
			decorate(evidence)
		}
		root = p
		root.Workspace = t.TempDir()
		if err := os.Chmod(root.Workspace, 0700); err != nil {
			t.Fatal(err)
		}
		lane = root
		lane.Workspace = filepath.Join(root.Workspace, "qualification")
		if err := os.Mkdir(lane.Workspace, 0700); err != nil {
			t.Fatal(err)
		}
		rootPin, err := pinQualificationWorkspace(root.Workspace)
		if err != nil {
			t.Fatal(err)
		}
		defer rootPin.Close()
		lanePin, err := pinQualificationWorkspace(lane.Workspace)
		if err != nil {
			t.Fatal(err)
		}
		defer lanePin.Close()
		journals := filepath.Join(lane.Workspace, "operations")
		if err := os.Mkdir(journals, 0700); err != nil {
			t.Fatal(err)
		}
		for i, env := range []*CheckpointTransitionEnvironment{&evidence.Source, &evidence.Target} {
			env.Root.WorkspaceDevice = rootPin.identity.Device
			env.Root.WorkspaceInode = rootPin.identity.Inode
			env.Root.ProfileSHA256 = profileHash(root)
			env.Qualification.WorkspaceDevice = lanePin.identity.Device
			env.Qualification.WorkspaceInode = lanePin.identity.Inode
			env.Qualification.ProfileSHA256 = profileHash(lane)
			at := created.Add(-time.Minute)
			if i == 1 {
				at = time.Now().UTC().Add(-time.Second)
			}
			r := qualificationReceipt(t)
			r.OperationID = strings.Repeat([]string{"a1", "b2"}[i], 16)
			r.StartedAt = at
			r.CompletedAt = at.Add(time.Millisecond)
			r.ProfileSHA256 = profileHash(lane)
			r.HostGeneration = &env.Qualification
			r.GenerationSHA256 = env.Qualification.hash()
			capture := QualificationProvenance{Version: 1, Root: env.Root, Lane: env.Qualification, RootCompatibility: env.Compatibility, LaneCompatibility: env.Compatibility, Receipt: r, ReceiptSHA256: snapshotHash(r), StartedAt: at, CompletedAt: r.CompletedAt}
			if !capture.Valid() {
				t.Fatal("invalid synthetic capture", i)
			}
			if err := writeQualificationProvenance(rootPin, capture); err != nil {
				t.Fatal(err)
			}
			if err := writeExclusive(journals, r.OperationID+".intent.json", intent{GenerationSHA256: r.GenerationSHA256, OperationID: r.OperationID, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt}); err != nil {
				t.Fatal(err)
			}
			if err := writeExclusive(journals, r.OperationID+".receipt.json", r); err != nil {
				t.Fatal(err)
			}
			accepted := QualificationProvenanceAcceptance{Version: 1, NodeID: nodeID, ChallengeID: r.OperationID, Epoch: int64(i + 1), GenerationSHA256: r.GenerationSHA256, ReceiptSHA256: capture.ReceiptSHA256, ProvenanceSHA256: capture.SHA256(), AcceptedAt: r.CompletedAt, ValidUntil: r.CompletedAt.Add(15 * time.Minute)}
			grant, err := signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, accepted.SHA256(), accepted.NodeID, accepted.GenerationSHA256, accepted.ChallengeID, accepted.AcceptedAt, accepted.AcceptedAt.Add(30*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			record := AcceptedQualificationProvenance{Version: 1, Acceptance: accepted, Grant: grant}
			if !record.ValidFor(capture, signer.PublicKey()) {
				t.Fatal("invalid acceptance", i)
			}
			raw, _ := json.Marshal(record)
			if err := os.WriteFile(filepath.Join(root.Workspace, "qualification-provenance", r.OperationID+".accepted.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			*env, err = capture.EnvironmentForCompatibility(env.Compatibility)
			if err != nil {
				t.Fatal(err)
			}
			if i == 1 {
				target = capture
			}
		}
	}, true)
	if m.lock != nil {
		m.lock.Close()
		m.lock = nil
	}
	c := result.Command
	// Remove only the synthetic target execution artifacts to model pre-admission.
	raw, _ := json.Marshal(c.PriorOwnership)
	if err := os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".transition-resume-intent.json", ".transition-resumed.json", ".transition-execution.json"} {
		if err := os.Remove(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Identity.OperationID+suffix)); err != nil {
			t.Fatal(err)
		}
	}
	for _, suffix := range []string{".prepared.json", ".launched.json"} {
		if err := os.Remove(filepath.Join(m.p.Workspace, "persistent-ownership", c.Identity.OperationID+suffix)); err != nil {
			t.Fatal(err)
		}
	}
	// Physical target runtime backing from the fixture is not a retained attempt.
	for _, sub := range []string{"persistent-disks", "persistent-runtime"} {
		if err := os.RemoveAll(filepath.Join(m.p.Workspace, sub, c.Identity.OperationID)); err != nil {
			t.Fatal(err)
		}
	}
	f := &PersistentFleet{ctx: context.Background(), p: root, dir: t.TempDir(), limits: FleetLimits{UIDBase: m.p.UID, GIDBase: m.p.GID}, managers: map[string]*PersistentManager{c.Manifest.Source.DiskOwnerOperationID: m}, qualification: &qualificationLane{profile: lane}}
	entry := fleetEntry{Version: 1, OperationID: c.Manifest.Source.StartOperationID, CommandSHA256: c.Manifest.Source.StartCommandSHA256, Owner: c.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: profileHash(root), RuntimeUID: m.p.UID, RuntimeGID: m.p.GID, NetworkMode: "isolated_no_nic", RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256}
	if err := writeExclusive(f.dir, entry.OperationID+".json", entry); err != nil {
		t.Fatal(err)
	}
	observe := func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
		if err := ctx.Err(); err != nil {
			return HostGeneration{}, checkpoint.Compatibility{}, err
		}
		if p.Workspace == root.Workspace {
			return target.Root, target.RootCompatibility, nil
		}
		return target.Lane, target.LaneCompatibility, nil
	}
	return f, c, signer.PublicKey(), observe, signer
}

func TestTransitionPreparationRetainsProtectedPinsWithoutClaim(t *testing.T) {
	f, c, public, observe := transitionProtectedPreparationFixture(t)
	now := time.Now().UTC()
	q := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), resourceEnvelopeKey{}, resourceEnvelopeConfig{}))
	defer cancel()
	if _, err := f.entries(); err != nil {
		t.Fatal("fixture entries", err)
	}
	rp, err := pinQualificationWorkspace(f.p.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()
	for name, env := range map[string]CheckpointTransitionEnvironment{"source": c.Evidence.Source, "target": c.Evidence.Target} {
		capture, accepted, err := f.resolveTransitionCaptureLocked(ctx, rp, env, c.Evidence.NodeID, public)
		if err != nil {
			t.Fatalf("%s capture node=%s: %v", name, c.Evidence.NodeID, err)
		}
		if capture.Version != 1 || accepted.Version != 1 {
			t.Fatal("missing exact capture")
		}
	}
	pins, err := f.resolveTransitionProvenanceLocked(ctx, c, public, observe)
	if err != nil {
		t.Fatal("fixture provenance", err)
	}
	pins.Close()
	manager := f.managers[c.Manifest.Source.DiskOwnerOperationID]
	if err := transitionLaunchSourceFence(ctx, manager.p, c, false); err != nil {
		t.Fatal("fixture source fence", err)
	}
	if err := transitionNeverAbsent(manager.p.Workspace, c.Identity.OperationID); err != nil {
		t.Fatal("fixture never absent", err)
	}
	preparation, err := f.prepareTransitionResumeObserved(ctx, q, public, observe)
	if err != nil {
		t.Fatal("prepare protected session", err)
	}
	f.mu.Lock()
	session := f.transitionResumeSessions[preparation.SessionID]
	f.mu.Unlock()
	if session == nil || !preparation.ValidFor(q) {
		t.Fatal("missing prepared session")
	}
	defer func() { session.mu.Lock(); session.closeLocked(); session.mu.Unlock() }()
	// The session retains exclusive local ownership: the owner lock it took is
	// held until close (CKP-16).
	if _, err := checkpoint.ProveOwnerLock(session.manager.lock); err != nil || !session.borrowedLock {
		t.Fatal("prepared session does not hold the owner lock", err, session.borrowedLock)
	}
	cancel()
	if session.context.Err() != nil || session.context.Value(resourceEnvelopeKey{}) == nil {
		t.Fatal("request cancellation lost retained trusted context")
	}
	if err := session.payload.Revalidate(session.context); err != nil {
		t.Fatal(err)
	}
	if err := session.provenance.revalidate(session.context, f.p, f.qualification.profile, c, observe); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, c.Identity.OperationID+".json")); !os.IsNotExist(err) {
		t.Fatal("preparation created target route", err)
	}
	if err := transitionLaunchSourceFence(context.Background(), session.manager.p, c, false); err != nil {
		t.Fatal("preparation changed source owner", err)
	}
	session.mu.Lock()
	session.closeLocked()
	session.mu.Unlock()
	f.mu.Lock()
	remaining := len(f.transitionResumeSessions) + len(f.checkpointActivities)
	f.mu.Unlock()
	if remaining != 0 || session.manager.lock != nil || session.provenance.root != nil {
		t.Fatal("closed session retained resources")
	}
}

func TestTransitionPreparationRefusesUntrustedOrChangedEvidence(t *testing.T) {
	for _, kind := range []string{"missing-envelope", "wrong-key", "changed-observed-root", "missing-target-receipt"} {
		t.Run(kind, func(t *testing.T) {
			f, c, public, observe := transitionProtectedPreparationFixture(t)
			ctx := context.WithValue(context.Background(), resourceEnvelopeKey{}, resourceEnvelopeConfig{})
			switch kind {
			case "missing-envelope":
				ctx = context.Background()
			case "wrong-key":
				key, _ := executiongrant.GenerateKey()
				signer, _ := executiongrant.NewSigner(key)
				public = signer.PublicKey()
			case "changed-observed-root":
				old := observe
				observe = func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
					g, compat, err := old(ctx, p)
					g.Kernel += "-changed"
					return g, compat, err
				}
			case "missing-target-receipt":
				if err := os.Remove(filepath.Join(f.qualification.profile.Workspace, "operations", strings.Repeat("b2", 16)+".receipt.json")); err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now().UTC()
			q := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			if _, err := f.prepareTransitionResumeObserved(ctx, q, public, observe); err == nil {
				t.Fatal("unproven preparation accepted")
			}
			f.mu.Lock()
			remaining := len(f.transitionResumeSessions) + len(f.checkpointActivities)
			f.mu.Unlock()
			if remaining != 0 {
				t.Fatal("failed preparation retained lifecycle slot")
			}
			m := f.managers[c.Manifest.Source.DiskOwnerOperationID]
			if err := transitionLaunchSourceFence(context.Background(), m.p, c, false); err != nil {
				t.Fatal("failure changed checkpoint", err)
			}
			if _, err := os.Stat(filepath.Join(f.dir, c.Identity.OperationID+".json")); !os.IsNotExist(err) {
				t.Fatal("failed preparation published target route", err)
			}
		})
	}
}

func TestTransitionPreparationExpiryAndFleetShutdownReleasePins(t *testing.T) {
	for _, kind := range []string{"expiry", "fleet-shutdown"} {
		t.Run(kind, func(t *testing.T) {
			f, c, public, observe := transitionProtectedPreparationFixture(t)
			fleetCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.ctx = fleetCtx
			now := time.Now().UTC()
			expires := now.Add(time.Minute)
			if kind == "expiry" {
				expires = now.Add(time.Second)
			}
			q := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: expires}
			ctx := context.WithValue(context.Background(), resourceEnvelopeKey{}, resourceEnvelopeConfig{})
			p, err := f.prepareTransitionResumeObserved(ctx, q, public, observe)
			if err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			session := f.transitionResumeSessions[p.SessionID]
			f.mu.Unlock()
			if kind == "fleet-shutdown" {
				cancel()
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				session.mu.Lock()
				closed := session.closed
				session.mu.Unlock()
				if closed {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("session not closed after cancellation")
				}
				time.Sleep(time.Millisecond)
			}
			f.mu.Lock()
			remaining := len(f.transitionResumeSessions) + len(f.checkpointActivities)
			f.mu.Unlock()
			if remaining != 0 || session.manager.lock != nil || session.provenance.root != nil {
				t.Fatal("cancellation retained resources")
			}
			if err := transitionLaunchSourceFence(context.Background(), session.manager.p, c, false); err != nil {
				t.Fatal("cancellation changed ownership", err)
			}
		})
	}
}
