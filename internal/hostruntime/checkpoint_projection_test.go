package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func checkpointProjectionFixture(t *testing.T, requested ...string) (Profile, SuspendResult, ResumeCommand, func(checkpoint.Ownership)) {
	t.Helper()
	return checkpointProjectionFixtureWith(t, checkpointFixtureOptions{}, requested...)
}

// checkpointFixtureOptions change the fixture before any hash binds it. The
// zero value is the legacy fixture.
type checkpointFixtureOptions struct {
	shape            *runtimeprofile.Shape // nil keeps runtimeprofile.Legacy()
	profileArtifacts bool                  // the profile pins the source artifact hashes, as an installed helper's does
	// profile, when set, edits the profile and the suspend command's source
	// before any hash binds them (real artifacts for a real guarded boot).
	profile func(*Profile, *SuspendCommand)
}

func checkpointProjectionFixtureWith(t *testing.T, opts checkpointFixtureOptions, requested ...string) (Profile, SuspendResult, ResumeCommand, func(checkpoint.Ownership)) {
	t.Helper()
	parent := os.Getenv("SHAPEBOX_CHECKPOINT_TEST_PARENT")
	if parent == "" {
		var e error
		parent, e = os.UserHomeDir()
		if e != nil {
			t.Fatal(e)
		}
	}
	var dir string
	var e error
	if len(requested) >= 1 {
		dir = requested[0]
		e = os.Mkdir(dir, 0700)
	} else {
		dir, e = os.MkdirTemp(parent, ".checkpoint-projection-")
	}
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	c, manifest, resume := checkpointCommandFixture()
	binaryHash := sha256.Sum256([]byte("cold launch immutable binary fixture"))
	c.Source.FirecrackerSHA256 = hex.EncodeToString(binaryHash[:])
	c.Source.JailerSHA256 = c.Source.FirecrackerSHA256
	if opts.shape != nil {
		c.Resources = *opts.shape
		c.Source.RuntimeProfileSHA256 = opts.shape.SHA256()
		manifest.Resources = *opts.shape
		manifest.Artifacts.Memory.Bytes = opts.shape.MemoryMiB << 20
	}

	// Filesystem ownership/recovery fixtures bind the actual host incarnation
	// when available, allowing Linux root replay to use the real death verifier.
	if raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		boot := strings.TrimSpace(string(raw))
		if !ownershipBoot.MatchString(boot) {
			t.Fatal("invalid test host boot")
		}
		c.Compatibility.HostBootID = boot
		manifest.Compatibility = c.Compatibility
		resume.CurrentCompatibility = c.Compatibility
	}

	p := Profile{Workspace: dir, RuntimeProfile: &c.Resources, RuntimeProfileSHA256: c.Resources.SHA256()}
	if len(requested) == 2 && requested[1] == "fleet-runtime-identity" {
		p.UID = 61001
		p.GID = 61001
		p.PersistentNetworkMode = "isolated_no_nic"
	}
	if opts.profileArtifacts {
		p.Kernel = Artifact{SHA256: c.Source.KernelSHA256}
		p.RootFS = Artifact{SHA256: c.Source.RootFSSHA256}
		p.DataDisk = Artifact{SHA256: c.Source.DataDiskSHA256}
		p.Firecracker = Artifact{SHA256: c.Source.FirecrackerSHA256}
		p.Jailer = Artifact{SHA256: c.Source.JailerSHA256}
	}
	if opts.profile != nil {
		opts.profile(&p, &c)
	}
	c.Source.ProfileSHA256 = profileHash(p)
	manifest.Source = c.ManifestSource()
	resume.Manifest = manifest
	resume.ManifestSHA256 = manifest.SHA256()
	resume.ProfileSHA256 = profileHash(p)
	receipt := SuspendResult{Version: 1, Command: c, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(c.Source.StartOperationID, c.Source.StartCommandSHA256, c.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("b", 64), ExitedAt: manifest.CreatedAt.Add(time.Second)}, CompletedAt: resume.IssuedAt}
	journals := filepath.Join(dir, "persistent-checkpoints")
	store := filepath.Join(dir, "checkpoint-artifacts")
	artifacts := filepath.Join(store, c.CheckpointID)
	for _, d := range []string{journals, store, artifacts} {
		if e = os.Mkdir(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e = writeExclusive(journals, c.Source.SuspendOperationID+".suspend-intent.json", c); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(journals, c.Source.SuspendOperationID+".suspended.json", receipt); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(manifest.Canonical())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(artifacts, "manifest.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	putOwner := func(o checkpoint.Ownership) {
		t.Helper()
		raw, e := json.Marshal(o)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(store, c.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); e != nil {
			t.Fatal(e)
		}
	}
	putOwner(checkpoint.Ownership{Version: 1, CheckpointID: c.CheckpointID, ManifestSHA256: manifest.SHA256(), Revision: 1, Phase: "source_exited", SourceExit: &receipt.SourceExit})
	return p, receipt, resume, putOwner
}
func TestCheckpointProjectionReopenAndClaimBeforeIntent(t *testing.T) {
	p, s, r, put := checkpointProjectionFixture(t)
	g, e := readCheckpointProjection(context.Background(), p)
	if e != nil || g.active || g.diskMiB != 2*(s.Command.Resources.MemoryMiB+s.Command.Resources.DiskMiB+64) {
		t.Fatal("suspended accounting", g.active, g.diskMiB, e)
	}
	// Payloads are deliberately absent: metadata is not restore readiness.
	if _, e := os.Stat(filepath.Join(p.Workspace, "checkpoint-artifacts", s.Manifest.CheckpointID, "memory.bin")); !os.IsNotExist(e) {
		t.Fatal(e)
	}
	m := &PersistentManager{ctx: context.Background(), p: p}
	old, found, e := m.LookupSuspend(context.Background(), s.Command)
	if e != nil || !found || old.Manifest.SHA256() != s.Manifest.SHA256() {
		t.Fatal("reopened receipt", e)
	}
	identity := r.ResumeIdentity()
	put(checkpoint.Ownership{Version: 1, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &s.SourceExit, Resume: &identity})
	g, e = readCheckpointProjection(context.Background(), p)
	if e != nil || !g.active || g.diskMiB != 3*(s.Command.Resources.MemoryMiB+s.Command.Resources.DiskMiB+64) {
		t.Fatal("claim lost reservation", g.active, g.diskMiB, e)
	}
}
func TestCheckpointProjectionRefusesOrphanAndMismatchedCompletion(t *testing.T) {
	p, s, _, _ := checkpointProjectionFixture(t)
	path := filepath.Join(p.Workspace, "persistent-checkpoints", s.Command.Source.SuspendOperationID+".suspend-intent.json")
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if _, e := readCheckpointProjection(context.Background(), p); e == nil {
		t.Fatal("orphan receipt released compute")
	}
}
func TestFleetCheckpointActivityCancellationJoinsBeforeClose(t *testing.T) {
	service, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &PersistentFleet{ctx: service, cancel: cancel, dir: t.TempDir(), managers: map[string]*PersistentManager{}}
	f.mu.Lock()
	work, finish, e := f.beginCheckpointLocked(context.Background(), "owner")
	f.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	closed := make(chan error, 1)
	go func() { closed <- f.Close() }()
	select {
	case <-work.Done():
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel checkpoint work")
	}
	select {
	case e := <-closed:
		t.Fatal("Close released ownership before work joined", e)
	default:
	}
	finish()
	select {
	case e := <-closed:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not join completed work")
	}
}

func TestFleetCheckpointPreIntentActivityReservesDisk(t *testing.T) {
	f := &PersistentFleet{ctx: context.Background(), p: Profile{Workspace: t.TempDir()}, checkpointActivities: map[string]*fleetCheckpointActivity{"owner": {suspendID: "pending", diskMiB: 4096}}}
	_, _, resources, e := f.resourceUsage(map[string]fleetEntry{})
	if e != nil || resources.DiskMiB != 4096 {
		t.Fatalf("pre-intent reservation absent: %+v %v", resources, e)
	}
}
