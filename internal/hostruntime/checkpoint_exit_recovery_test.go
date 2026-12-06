package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func deadResumeFixture(t *testing.T, requested ...string) (*PersistentManager, CheckpointCleanupCommand, checkpointProjection) {
	t.Helper()
	p, s, c, put := checkpointProjectionFixture(t, requested...)
	// Model an accepted v5 machine command before deriving the resume hash,
	// ownership, and every durable receipt that binds that hash.
	c.MachineCommandSHA256 = strings.Repeat("7", 64)
	// The exit store performs full verification on Linux. Materialize real
	// sparse zero artifacts and bind their actual hashes into the manifest.
	artifactDir := filepath.Join(p.Workspace, "checkpoint-artifacts", s.Manifest.CheckpointID)
	for _, item := range []struct {
		name     string
		artifact *checkpoint.Artifact
	}{
		{checkpoint.RootFileName, &s.Manifest.Artifacts.Root},
		{checkpoint.DataFileName, &s.Manifest.Artifacts.Data},
		{checkpoint.MemoryFileName, &s.Manifest.Artifacts.Memory},
		{checkpoint.StateFileName, &s.Manifest.Artifacts.State},
	} {
		f, e := os.OpenFile(filepath.Join(artifactDir, item.name), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			t.Fatal(e)
		}
		if e = f.Truncate(item.artifact.Bytes); e != nil {
			f.Close()
			t.Fatal(e)
		}
		h := sha256.New()
		if _, e = io.Copy(h, f); e != nil {
			f.Close()
			t.Fatal(e)
		}
		item.artifact.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
		if e = f.Sync(); e != nil {
			f.Close()
			t.Fatal(e)
		}
		f.Close()
	}
	c.Manifest = s.Manifest
	c.ManifestSHA256 = s.Manifest.SHA256()
	manifestRaw, _ := json.Marshal(s.Manifest.Canonical())
	if e := os.WriteFile(filepath.Join(artifactDir, "manifest.json"), manifestRaw, 0600); e != nil {
		t.Fatal(e)
	}
	writeFixturePublicationProvenance(t, filepath.Dir(artifactDir), s.Manifest)
	suspendedRaw, _ := json.Marshal(s)
	if e := os.WriteFile(filepath.Join(p.Workspace, "persistent-checkpoints", s.Command.Source.SuspendOperationID+".suspended.json"), suspendedRaw, 0600); e != nil {
		t.Fatal(e)
	}

	status := observationFixture()
	status.RuntimeProfile = &c.Manifest.Resources
	status.RuntimeProfileSHA256 = c.Manifest.Resources.SHA256()
	status.OperationID = c.Identity.OperationID
	status.CommandSHA256 = c.SHA256()
	status.ProfileSHA256 = c.ProfileSHA256
	status.StartedAt = c.IssuedAt.Add(time.Second)
	runtime := checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), c.CurrentCompatibility.HostBootID)
	result := ResumeResult{Version: 1, Command: c, Status: status, Runtime: runtime, CompletedAt: status.StartedAt.Add(time.Second)}
	if !result.ValidFor(c) {
		t.Fatal("bad resume")
	}
	identity := c.ResumeIdentity()
	put(checkpoint.Ownership{Version: 1, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), Revision: 3, Phase: "resume_running", SourceExit: &s.SourceExit, Resume: &identity, Runtime: &runtime})
	dir := filepath.Join(p.Workspace, "persistent-checkpoints")
	for name, v := range map[string]any{c.Identity.OperationID + ".resume-intent.json": c, c.Identity.OperationID + ".resumed.json": result} {
		if e := writeExclusive(dir, name, v); e != nil {
			t.Fatal(e)
		}
	}
	_, prepared := ownershipFixture(t)
	prepared.OperationID = c.Identity.OperationID
	prepared.CommandSHA256 = c.SHA256()
	prepared.ProfileSHA256 = c.ProfileSHA256
	prepared.BootID = runtime.HostBootID
	prepared.Cgroup = ObjectIdentity{runtime.CgroupDevice, runtime.CgroupInode}
	if e := writePersistentPrepared(p.Workspace, prepared); e != nil {
		t.Fatal(e)
	}
	hash, _ := prepared.SHA256()
	launch := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: prepared.OperationID, PreparedSHA256: hash, Process: ProcessIdentity{runtime.PID, runtime.StartTicks}, Executable: ObjectIdentity{1, 9}, LaunchedAt: prepared.PreparedAtUTC.Add(time.Second)}
	if e := writePersistentLaunched(p.Workspace, prepared, launch); e != nil {
		t.Fatal(e)
	}
	command := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("9", 32), MachineID: s.Manifest.Source.MachineID, NodeID: s.Manifest.Source.NodeID, NodeGenerationSHA256: s.Manifest.Source.NodeGenerationSHA256, StartOperationID: c.Identity.OperationID, StartCommandSHA256: c.SHA256(), DiskOwnerOperationID: s.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: c.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256()}}}
	lock, e := persistentLock(p.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { lock.Close() })
	m := &PersistentManager{ctx: context.Background(), p: p, lock: lock}
	g, e := readCheckpointProjection(context.Background(), p)
	if e != nil {
		t.Fatal(e)
	}
	return m, command, g
}
func TestDeadResumeRecoveryPublishesExactExitAndRepairsLostJournal(t *testing.T) {
	m, c, g := deadResumeFixture(t)
	ctx := context.Background()
	drain := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
		if _, e := os.Stat(filepath.Join(m.p.Workspace, "checkpoint-deletions", "intent.json")); e != nil {
			t.Fatal("drain before intent")
		}
		return nil
	}
	if e := m.recoverCheckpointExit(ctx, c, g, recoveryOK, drain); e != nil {
		t.Fatal(e)
	}
	g, e := readCheckpointProjection(ctx, m.p)
	if e != nil || g.active {
		t.Fatal("recovered graph", e)
	}
	proof := g.exited[c.StartOperationID]
	if e = os.Remove(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.StartOperationID+".resume-exited.json")); e != nil {
		t.Fatal(e)
	}
	g, e = readCheckpointProjection(ctx, m.p)
	if e != nil || !g.active {
		t.Fatal("gap must retain hold", e)
	}
	if e = m.recoverCheckpointExit(ctx, c, g, recoveryOK, drain); e != nil {
		t.Fatal(e)
	}
	g, e = readCheckpointProjection(ctx, m.p)
	if e != nil || g.active || g.exited[c.StartOperationID] != proof {
		t.Fatal("replay changed exit", e)
	}
	if _, e = os.Stat(filepath.Join(m.p.Workspace, "persistent", c.StartOperationID+".stopped.json")); !os.IsNotExist(e) {
		t.Fatal("fabricated cold stop")
	}
}
func TestDeadResumeRecoveryRejectsBeforeMutation(t *testing.T) {
	for _, kind := range []string{"pins", "current", "live", "drain"} {
		t.Run(kind, func(t *testing.T) {
			m, c, g := deadResumeFixture(t)
			validate := recoveryOK
			drain := recoveryOK
			switch kind {
			case "pins":
				c.Checkpoints = nil
			case "current":
				c.StartCommandSHA256 = strings.Repeat("0", 64)
			case "live":
				validate = func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
					return ErrRecoveryRequired
				}
			case "drain":
				drain = func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
					return ErrRecoveryRequired
				}
			}
			if e := m.recoverCheckpointExit(context.Background(), c, g, validate, drain); e == nil {
				t.Fatal("accepted")
			}
			if _, e := os.Stat(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.StartOperationID+".resume-recovery.json")); !os.IsNotExist(e) {
				t.Fatal("premature proof")
			}
			if kind != "drain" {
				if _, e := os.Stat(filepath.Join(m.p.Workspace, "checkpoint-deletions")); !os.IsNotExist(e) {
					t.Fatal("mutation before proof")
				}
			}
		})
	}
}

func TestDeadResumeCanceledValidationDoesNotWrite(t *testing.T) {
	m, c, g := deadResumeFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	validate := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { cancel(); return nil }
	if e := m.recoverCheckpointExit(ctx, c, g, validate, recoveryOK); e != context.Canceled {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(m.p.Workspace, "checkpoint-deletions")); !os.IsNotExist(e) {
		t.Fatal("canceled validation wrote intent")
	}
}
func TestDeadResumeDrainFailureRetainsIntentAndReplays(t *testing.T) {
	m, c, g := deadResumeFixture(t)
	ctx := context.Background()
	fail := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
		return ErrRecoveryRequired
	}
	if e := m.recoverCheckpointExit(ctx, c, g, recoveryOK, fail); e == nil {
		t.Fatal("failure accepted")
	}
	if e := m.recoverCheckpointExit(ctx, c, g, recoveryOK, recoveryOK); e != nil {
		t.Fatal("retry", e)
	}
}

func TestDeadResumeCanceledAfterDrainRetainsIntentWithoutExit(t *testing.T) {
	m, c, g := deadResumeFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	drain := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { cancel(); return nil }
	if e := m.recoverCheckpointExit(ctx, c, g, recoveryOK, drain); e != context.Canceled {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(m.p.Workspace, "checkpoint-deletions", "intent.json")); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.StartOperationID+".resume-recovery.json")); !os.IsNotExist(e) {
		t.Fatal("canceled drain published exit")
	}
	if e := m.recoverCheckpointExit(context.Background(), c, g, recoveryOK, recoveryOK); e != nil {
		t.Fatal("retry after drained cancellation", e)
	}
}

func TestDeadResumePendingShutdownRefusesBeforeResourceProof(t *testing.T) {
	m, c, g := deadResumeFixture(t)
	dir := filepath.Join(m.p.Workspace, "persistent-shutdown")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, c.StartOperationID+".intent.json"), []byte("retained pending evidence"), 0600); e != nil {
		t.Fatal(e)
	}
	forbidden := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
		t.Fatal("pending shutdown inspected for recovery")
		return nil
	}
	if e := m.recoverCheckpointExit(context.Background(), c, g, forbidden, forbidden); e == nil {
		t.Fatal("pending shutdown accepted")
	}
}
