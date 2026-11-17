//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func transitionNeverFixture(t *testing.T) (*PersistentFleet, TransitionTerminalCommand) {
	t.Helper()
	m, r, o := transitionExecutionOnDiskFixture(t, true, true)
	// Model the audited pre-prepared clone phase; no execution is inferred from
	// this test setup. The real executable provenance observer is injected below.
	o.Phase = "transition_claimed"
	o.Revision--
	o.Runtime = nil
	raw, _ := json.Marshal(o)
	if err := os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", r.Command.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(m.p.Workspace, "persistent-checkpoints", r.Command.Identity.OperationID+".transition-resumed.json"), filepath.Join(m.p.Workspace, "persistent-ownership", r.Command.Identity.OperationID+".prepared.json"), filepath.Join(m.p.Workspace, "persistent-ownership", r.Command.Identity.OperationID+".launched.json")} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	f := &PersistentFleet{ctx: context.Background(), p: m.p, dir: t.TempDir(), limits: FleetLimits{UIDBase: m.p.UID, GIDBase: m.p.GID}, managers: map[string]*PersistentManager{r.Command.Manifest.Source.DiskOwnerOperationID: m}}
	for _, identity := range []struct{ id, hash string }{{r.Command.Manifest.Source.DiskOwnerOperationID, r.Command.Manifest.Source.StartCommandSHA256}, {r.Command.Identity.OperationID, r.Command.SHA256()}} {
		entry := fleetEntry{Version: 1, OperationID: identity.id, CommandSHA256: identity.hash, Owner: r.Command.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: profileHash(f.p), RuntimeUID: m.p.UID, RuntimeGID: m.p.GID, NetworkMode: "isolated_no_nic", RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256}
		if err := writeExclusive(f.dir, identity.id+".json", entry); err != nil {
			t.Fatal(err)
		}
	}
	c := TransitionTerminalCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: r.Command, ExpectedOwnership: o, Kind: "never_launched", IssuedAt: time.Now().UTC()}
	if !c.Valid() {
		t.Fatal("invalid neverlaunch fixture")
	}
	return f, c
}
func prepareTransitionNeverFixture(t *testing.T, f *PersistentFleet, c TransitionTerminalCommand) TransitionTerminalExecution {
	t.Helper()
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
	preparation, err := f.prepareTransitionNeverTerminal(context.Background(), q, audit, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Resume.CurrentCompatibility, nil
	})
	if err != nil {
		t.Fatal("neverlaunch preparation", err)
	}
	return TransitionTerminalExecution{Command: c, Preparation: preparation}
}
func TestTransitionNeverQuarantinesExactCopyAndRepairs(t *testing.T) {
	f, c := transitionNeverFixture(t)
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	e := prepareTransitionNeverFixture(t, f, c)
	result, err := f.executeTransitionNeverTerminal(context.Background(), e, nil)
	if err != nil || !result.ValidFor(c) || result.Exit != nil {
		t.Fatal("neverlaunch retirement", err)
	}
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "persistent-disks", c.Resume.Identity.OperationID)); !os.IsNotExist(err) {
		t.Fatal("source clone still present")
	}
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "checkpoint-transition-quarantine", c.Resume.Identity.OperationID)); err != nil {
		t.Fatal("quarantine absent", err)
	}
	repair := prepareTransitionNeverFixture(t, f, c)
	again, err := f.executeTransitionNeverTerminal(context.Background(), repair, nil)
	if err != nil || again.SHA256() != result.SHA256() {
		t.Fatal("repair", err)
	}
	store, err := checkpoint.Open(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	owner, found, err := store.LookupTransitionOwnership(context.Background(), c.Resume.Manifest.CheckpointID, c.Resume.ManifestSHA256)
	if err != nil || !found || owner.Phase != "transition_quarantined" || owner.UnlaunchedRetirement == nil || *owner.UnlaunchedRetirement != result.StoreRetirement() {
		t.Fatal("wrong typed terminal owner", err)
	}
	if _, err = store.Verify(context.Background(), c.Resume.Manifest.CheckpointID, c.Resume.ManifestSHA256); err != nil {
		t.Fatal("source checkpoint changed", err)
	}
}

func TestTransitionNeverBoundaryRepairRetainsSource(t *testing.T) {
	for _, boundary := range []string{"fence_published", "plan_published", "quarantine_renamed", "receipt_published", "ownership_committed"} {
		t.Run(boundary, func(t *testing.T) {
			f, c := transitionNeverFixture(t)
			e := prepareTransitionNeverFixture(t, f, c)
			interrupted := false
			if _, err := f.executeTransitionNeverTerminal(context.Background(), e, func(point string) error {
				if point == boundary {
					interrupted = true
					return ErrRecoveryRequired
				}
				return nil
			}); err == nil || !interrupted {
				t.Fatal("boundary not interrupted", err)
			}
			repair := prepareTransitionNeverFixture(t, f, c)
			result, err := f.executeTransitionNeverTerminal(context.Background(), repair, nil)
			if err != nil || !result.ValidFor(c) {
				t.Fatal("boundary repair", err)
			}
		})
	}
}
func TestTransitionNeverRefusesAnyPreparedRecord(t *testing.T) {
	f, c := transitionNeverFixture(t)
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	path := filepath.Join(m.p.Workspace, "persistent-ownership", c.Resume.Identity.OperationID+".prepared.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	q := TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	audit := func(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error) {
		p := filepath.Join(m.p.Workspace, "terminal-test-executor")
		var st unix.Stat_t
		if err := unix.Stat(p, &st); err != nil {
			return transitionNeverExecutorEvidence{}, err
		}
		return transitionNeverExecutorEvidence{Path: p, Object: ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}}, nil
	}
	if _, err := f.prepareTransitionNeverTerminal(context.Background(), q, audit, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Resume.CurrentCompatibility, nil
	}); err == nil {
		t.Fatal("ambiguous prepared launch mislabeled never launched")
	}
	if _, err := os.Stat(filepath.Join(m.p.Workspace, "checkpoint-transition-quarantine")); !os.IsNotExist(err) {
		t.Fatal("ambiguous refusal mutated quarantine")
	}
}

func TestTransitionNeverCanceledAfterPlanDoesNotRename(t *testing.T) {
	f, c := transitionNeverFixture(t)
	e := prepareTransitionNeverFixture(t, f, c)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := f.executeTransitionNeverTerminal(ctx, e, func(point string) error {
		if point == "plan_published" {
			cancel()
		}
		return nil
	})
	if err == nil {
		t.Fatal("canceled rename accepted")
	}
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	if _, err := os.Stat(filepath.Join(m.p.Workspace, "persistent-disks", c.Resume.Identity.OperationID)); err != nil {
		t.Fatal("copy moved after cancellation", err)
	}
	repair := prepareTransitionNeverFixture(t, f, c)
	if _, err := f.executeTransitionNeverTerminal(context.Background(), repair, nil); err != nil {
		t.Fatal("repair", err)
	}
}
