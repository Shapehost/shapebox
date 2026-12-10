//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

func transitionRepairFixture(t *testing.T) (*PersistentFleet, TransitionTerminalCommand, string) {
	f, c := transitionNeverFixture(t)
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	raw, _ := json.Marshal(c.Resume.PriorOwnership)
	if err := os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Resume.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(f.dir, c.Resume.Identity.OperationID+".json"), filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".transition-resume-intent.json")} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	e := transitionPreparedExecutionFixture(c.Resume)
	key, _ := executiongrant.GenerateKey()
	signer, _ := executiongrant.NewSigner(key)
	at := e.Preparation.PreparedAt
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Resume.Evidence.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.Resume.Identity.OperationID, at, at.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	a := TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: grant}
	c.RepairAuthorization = &a
	if !c.Valid() || !a.Valid(signer.PublicKey()) {
		t.Fatal("invalid repair fixture")
	}
	raw, _ = json.Marshal(a)
	if err = os.WriteFile(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".transition-execution.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return f, c, signer.PublicKey()
}
func prepareTransitionRepairFixture(t *testing.T, f *PersistentFleet, c TransitionTerminalCommand, public string) TransitionTerminalExecution {
	now := time.Now().UTC()
	q := TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	audit := func(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error) {
		path := filepath.Join(f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID].p.Workspace, "terminal-test-executor")
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			return transitionNeverExecutorEvidence{}, err
		}
		return transitionNeverExecutorEvidence{Path: path, Object: ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}}, nil
	}
	p, err := f.prepareTransitionNeverTerminalAuthority(context.Background(), q, audit, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Resume.CurrentCompatibility, nil
	}, public)
	if err != nil {
		t.Fatal("prepare explicit repair", err)
	}
	return TransitionTerminalExecution{Command: c, Preparation: p}
}
func TestTransitionTerminalRepairNeverLaunchesAndReplaysBoundaries(t *testing.T) {
	for _, boundary := range []string{"fence_published", "repair_route_published", "repair_claim_published", "repair_intent_published"} {
		t.Run(boundary, func(t *testing.T) {
			f, c, public := transitionRepairFixture(t)
			m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
			e := prepareTransitionRepairFixture(t, f, c, public)
			if _, err := f.executeTransitionNeverTerminal(context.Background(), e, func(stage string) error {
				if stage == boundary {
					return errors.New("interrupted repair")
				}
				return nil
			}); err == nil {
				t.Fatal("boundary did not interrupt")
			}
			e = prepareTransitionRepairFixture(t, f, c, public)
			result, err := f.executeTransitionNeverTerminal(context.Background(), e, nil)
			if err != nil || !result.ValidFor(c) {
				t.Fatal("repair terminal replay", err)
			}
			g, err := readCheckpointAccountingProjection(context.Background(), m.p)
			owner := g.transitionOwners[c.Resume.Manifest.Source.SuspendOperationID]
			if err != nil || owner.UnlaunchedRetirement == nil || owner.Runtime != nil || len(g.transitionResumed) != 0 || !g.active {
				t.Fatal("repair invented runtime or released debt", err)
			}
			if err = transitionNeverAbsent(m.p.Workspace, c.Resume.Identity.OperationID); err != nil {
				t.Fatal("unexpected child state", err)
			}
		})
	}
}

func TestTransitionTerminalRepairProcessDeath(t *testing.T) {
	for _, boundary := range []string{"fence_published", "repair_route_published", "repair_claim_published", "repair_intent_published", "plan_published", "quarantine_renamed", "receipt_published", "ownership_committed"} {
		t.Run(boundary, func(t *testing.T) {
			f, c, public := transitionRepairFixture(t)
			m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
			if m.lock != nil {
				m.lock.Close()
				m.lock = nil
			}
			in := transitionTerminalCrashInput{Directory: f.dir, Profile: m.p, Command: c, Boundary: boundary, PublicKey: public}
			raw, _ := json.Marshal(in)
			path := filepath.Join(t.TempDir(), "repair-child.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			binary, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, binary, "-test.run=^TestTransitionTerminalCrashChild$", "-test.v")
			child.Env = append(os.Environ(), "SHAPEBOX_TRANSITION_TERMINAL_CRASH="+path)
			output, err := child.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 93 {
				t.Fatalf("child missed repair death boundary: %v %s", err, output)
			}
			e := prepareTransitionRepairFixture(t, f, c, public)
			result, err := f.executeTransitionNeverTerminal(context.Background(), e, nil)
			if err != nil || !result.ValidFor(c) {
				t.Fatal("process death repair", err)
			}
			replay, found, err := f.LookupTransitionTerminal(context.Background(), c)
			if err != nil || !found || replay.SHA256() != result.SHA256() {
				t.Fatal("repair lookup", err)
			}
		})
	}
}

func TestTransitionTerminalRepairRechecksAuthorityBeforeMutation(t *testing.T) {
	f, c, public := transitionRepairFixture(t)
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	e := prepareTransitionRepairFixture(t, f, c, public)
	ownerPath := filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Resume.Manifest.CheckpointID+".ownership.json")
	before, err := os.ReadFile(ownerPath)
	if err != nil {
		t.Fatal(err)
	}
	altered := *c.RepairAuthorization
	altered.Grant.Signature = "replaced-after-preparation"
	raw, _ := json.Marshal(altered)
	if err = os.WriteFile(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".transition-execution.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = f.executeTransitionNeverTerminal(context.Background(), e, nil); err == nil {
		t.Fatal("replaced authority accepted")
	}
	after, err := os.ReadFile(ownerPath)
	if err != nil || string(before) != string(after) {
		t.Fatal("failed repair changed ownership", err)
	}
	if _, err = os.Lstat(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".transition-terminal-intent.json")); !os.IsNotExist(err) {
		t.Fatal("failed repair published terminal intent", err)
	}
	if _, err = os.Lstat(filepath.Join(f.dir, c.Resume.Identity.OperationID+".json")); !os.IsNotExist(err) {
		t.Fatal("failed repair created target alias", err)
	}
}

func TestTransitionNoDeliveryProcessDeath(t *testing.T) {
	for _, boundary := range []string{"fence_published", "repair_authority_recorded", "repair_route_published", "repair_claim_published", "repair_intent_published", "plan_published", "quarantine_renamed", "receipt_published", "ownership_committed"} {
		t.Run(boundary, func(t *testing.T) {
			f, c, public := transitionRepairFixture(t)
			c.NoDelivery = true
			if err := os.RemoveAll(filepath.Join(f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID].p.Workspace, "persistent-disks", c.Resume.Identity.OperationID)); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID].p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".transition-execution.json")); err != nil {
				t.Fatal(err)
			}
			m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
			if m.lock != nil {
				m.lock.Close()
				m.lock = nil
			}
			in := transitionTerminalCrashInput{Directory: f.dir, Profile: m.p, Command: c, Boundary: boundary, PublicKey: public}
			raw, _ := json.Marshal(in)
			path := filepath.Join(t.TempDir(), "repair-child.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			binary, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, binary, "-test.run=^TestTransitionTerminalCrashChild$", "-test.v")
			child.Env = append(os.Environ(), "SHAPEBOX_TRANSITION_TERMINAL_CRASH="+path)
			output, err := child.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 93 {
				t.Fatalf("child missed repair death boundary: %v %s", err, output)
			}
			e := prepareTransitionRepairFixture(t, f, c, public)
			result, err := f.executeTransitionNeverTerminal(context.Background(), e, nil)
			if err != nil || !result.ValidFor(c) {
				t.Fatal("process death repair", err)
			}
			replay, found, err := f.LookupTransitionTerminal(context.Background(), c)
			if err != nil || !found || replay.SHA256() != result.SHA256() {
				t.Fatal("repair lookup", err)
			}
		})
	}
}

func TestTransitionNoDeliveryRefusesAuthBeforeFence(t *testing.T) {
	f, c, public := transitionRepairFixture(t)
	c.NoDelivery = true
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	if err := verifyTransitionRepairAuthority(context.Background(), m.p, c, public); err == nil {
		t.Fatal("already delivered authority relabeled no-delivery")
	}
	if _, err := os.Stat(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".transition-terminal-intent.json")); !os.IsNotExist(err) {
		t.Fatal("refusal wrote fence", err)
	}
}

func TestTransitionNoDeliveryRefusesAuthorityAppearingAfterPreparation(t *testing.T) {
	f, c, public := transitionRepairFixture(t)
	c.NoDelivery = true
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	authPath := filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".transition-execution.json")
	original, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(authPath); err != nil {
		t.Fatal(err)
	}
	if err = os.RemoveAll(filepath.Join(m.p.Workspace, "persistent-disks", c.Resume.Identity.OperationID)); err != nil {
		t.Fatal(err)
	}
	e := prepareTransitionRepairFixture(t, f, c, public)
	if err = os.WriteFile(authPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = f.executeTransitionNeverTerminal(context.Background(), e, nil); err == nil {
		t.Fatal("late delivered authority accepted without original terminal fence")
	}
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".transition-terminal-intent.json")); !os.IsNotExist(err) {
		t.Fatal("late-authority refusal wrote terminal fence", err)
	}
}
