//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
	"golang.org/x/sys/unix"
)

// G4 of docs/runbooks/m5-lab02-installed-transition.md planned to create the
// claimed, never-launched ordinary resume by filling the workspace filesystem
// so that checkpointSpace refuses after ClaimResume and the intent write. The
// installed helper is a PersistentFleet (localhelper/server.go:92), whose
// Resume runs fleet_capacity before the claim (fleet_checkpoint.go:211-225):
// qualificationResourceCapacity -> fleetHostResourceCapacity, which needs
// Bavail*Bsize >= (reserved disk + 768) MiB on the same workspace filesystem
// (fleet_linux.go:33-38). The reserved disk already includes this attempt's
// own memory_mib + disk_mib + 64, which is all checkpointSpace(p, false) asks
// for (checkpoint_backend_linux.go:107-121). These tests run both real checks
// against one real XFS; see docs/runbooks/m5-g4-predecessor-fault.md.
//
// They need root and an empty, writable XFS mount; they are skipped otherwise:
//   AGENTS_CLOUD_G4_XFS_ROOT         plain XFS (at least 1 GiB)
//   AGENTS_CLOUD_G4_XFS_PQUOTA_ROOT  XFS mounted with prjquota, xfs_io and xfs_quota on PATH

const g4ProjectID = 46104

func g4Root(t *testing.T, env string) string {
	t.Helper()
	root := os.Getenv(env)
	if root == "" {
		t.Skip(env + " is not set")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	var fs unix.Statfs_t
	if e := unix.Statfs(root, &fs); e != nil || fs.Type != 0x58465342 {
		t.Fatalf("%s=%s is not XFS: %v", env, root, e)
	}
	entries, e := os.ReadDir(root)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if entry.Name() != "lost+found" {
			t.Fatalf("%s is not empty: %s", root, entry.Name())
		}
	}
	return root
}

// g4Layout mirrors the installed layout on the lab-owned filesystem: the
// workspace, the fleet owner directory that a fleet member's Profile.Workspace
// names (fleet.go:207), and a lab-owned sibling directory for the filler.
func g4Layout(t *testing.T, root string) (workspace, owner, lab string, p Profile) {
	t.Helper()
	workspace = filepath.Join(root, "workspace")
	owner = filepath.Join(workspace, "fleet", strings.Repeat("a", 32))
	lab = filepath.Join(root, "lab-fault")
	for _, d := range []string{owner, lab} {
		if e := os.MkdirAll(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	t.Cleanup(func() {
		os.RemoveAll(workspace)
		os.RemoveAll(lab)
	})
	shape := runtimeprofile.Shape{Version: 1, VCPUs: 1, MemoryMiB: 32, OverheadMiB: 32, DiskMiB: 48, SnapshotMiB: 48, PidsMax: 64}
	p = Profile{Workspace: owner, RuntimeProfile: &shape}
	return workspace, owner, lab, p
}

func g4Bavail(t *testing.T, path string) (blocks, bsize uint64) {
	t.Helper()
	var fs unix.Statfs_t
	if e := unix.Statfs(path, &fs); e != nil {
		t.Fatal(e)
	}
	return fs.Bavail, uint64(fs.Bsize)
}

// The fleet's weakest possible pre-claim request for this resume: only the
// attempt's own reservation (fleet_checkpoint.go:218), no source checkpoint
// (fleet.go:353), no qualification reserve (qualification_lane.go:145-146).
// On lab02 every one of those is added, so the real check is stricter still.
func g4FleetCapacity(p Profile, workspace string) error {
	s := p.RuntimeShape()
	return fleetHostResourceCapacity(workspace, s.MemoryBudgetMiB(), s.MemoryMiB+s.DiskMiB+64)
}

func TestG4WorkspaceFillerIsRefusedBeforeTheClaim(t *testing.T) {
	root := g4Root(t, "AGENTS_CLOUD_G4_XFS_ROOT")
	workspace, _, lab, p := g4Layout(t, root)
	need := uint64(p.RuntimeShape().MemoryMiB+p.RuntimeShape().DiskMiB+64) << 20
	free, bsize := g4Bavail(t, workspace)
	if free*bsize < need+(768<<20)+(64<<20) {
		t.Fatalf("the test filesystem is too small: %d bytes free", free*bsize)
	}
	base := free * bsize
	filler := filepath.Join(lab, "filler")
	var targets []uint64
	for mib := uint64(0); mib<<20 <= need+(768<<20)+(64<<20); mib += 8 {
		targets = append(targets, mib<<20)
	}
	for _, b := range []uint64{need - bsize, need, need + bsize, need + (768 << 20) - bsize, need + (768 << 20), need + (768 << 20) + bsize} {
		targets = append(targets, b)
	}
	var spaceRefused, fleetPassed int
	for _, target := range targets {
		os.Remove(filler)
		if target < base {
			f, e := os.OpenFile(filler, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				t.Fatal(e)
			}
			// Fully allocated, as the runbook requires of the lab image. XFS
			// metadata makes the last few MiB unallocatable; back off by 1 MiB.
			size := int64(base - target)
			for e = unix.Fallocate(int(f.Fd()), 0, 0, size); e == unix.ENOSPC && size > 1<<20; e = unix.Fallocate(int(f.Fd()), 0, 0, size) {
				size -= 1 << 20
				if e = f.Truncate(0); e != nil {
					break
				}
			}
			f.Close()
			if e != nil {
				t.Fatalf("fallocate to leave %d bytes: %v", target, e)
			}
		}
		available, _ := g4Bavail(t, workspace)
		fleet := g4FleetCapacity(p, workspace)
		space := checkpointSpace(p, false)
		if fleet == nil {
			fleetPassed++
			if space != nil {
				t.Fatalf("Bavail %d bytes: fleet_capacity passes and checkpointSpace refuses: a post-claim free-space refusal exists", available*bsize)
			}
		}
		if space != nil {
			spaceRefused++
		}
	}
	if spaceRefused == 0 || fleetPassed == 0 {
		t.Fatalf("degenerate sweep: checkpointSpace refused %d times, fleet_capacity passed %d times", spaceRefused, fleetPassed)
	}
	t.Logf("%d fill levels: checkpointSpace refused at %d, all of them already refused by fleet_capacity; fleet_capacity passed at %d", len(targets), spaceRefused, fleetPassed)
}

func g4Run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, e := exec.Command(name, args...).CombinedOutput()
	if e != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, e, out)
	}
	return string(out)
}

func g4ProjectOf(t *testing.T, path string) int {
	t.Helper()
	out := g4Run(t, "xfs_io", "-r", "-c", "lsproj", path)
	_, value, ok := strings.Cut(strings.TrimSpace(out), "projid = ")
	n, e := strconv.Atoi(value)
	if !ok || e != nil {
		t.Fatalf("lsproj %s: %q", path, out)
	}
	return n
}

// The only per-directory statfs divergence on one XFS is a project quota on
// the directory statfs is called on (XFS reports the project limit when that
// inode has PROJINHERIT and project quota is enforced). checkpointSpace stats
// the fleet owner directory, fleet_capacity the workspace, so a project quota
// on the owner directory separates them. That directory is a product path;
// this test records what the alternative does and what it leaves behind.
//
// After the source suspend, persistent-checkpoints/ and checkpoint-artifacts/
// already exist under the owner directory (persistent_checkpoint_manager.go:15),
// and ClaimResume and the intent write go inside them. XFS inherits a project
// ID only from the immediate parent, so those records stay untagged: the quota
// neither limits nor marks them. Only a new direct child of the owner
// directory would inherit the project ID.
func TestG4OwnerProjectQuotaSeparatesTheTwoChecks(t *testing.T) {
	root := g4Root(t, "AGENTS_CLOUD_G4_XFS_PQUOTA_ROOT")
	for _, tool := range []string{"xfs_io", "xfs_quota"} {
		if _, e := exec.LookPath(tool); e != nil {
			t.Skip(tool + " is not on PATH")
		}
	}
	workspace, owner, _, p := g4Layout(t, root)
	need := uint64(p.RuntimeShape().MemoryMiB+p.RuntimeShape().DiskMiB+64) << 20
	journal := filepath.Join(owner, "persistent-checkpoints")
	if e := os.Mkdir(journal, 0700); e != nil {
		t.Fatal(e)
	}
	// Stands in for the source capture, written before the fault.
	if e := os.WriteFile(filepath.Join(owner, "existing"), make([]byte, 1<<20), 0600); e != nil {
		t.Fatal(e)
	}
	if fleet, space := g4FleetCapacity(p, workspace), checkpointSpace(p, false); fleet != nil || space != nil {
		t.Fatalf("before the fault: fleet %v, space %v", fleet, space)
	}
	before := g4Run(t, "xfs_io", "-r", "-c", "stat", owner)
	id := strconv.Itoa(g4ProjectID)
	g4Run(t, "xfs_io", "-c", "chproj "+id, "-c", "chattr +P", owner)
	limit := (need >> 20) / 2 // MiB: below the resume's need
	g4Run(t, "xfs_quota", "-x", "-c", "limit -p bhard="+strconv.FormatUint(limit, 10)+"m "+id, root)
	clear := func() {
		exec.Command("xfs_quota", "-x", "-c", "limit -p bhard=0 "+id, root).Run()
		exec.Command("xfs_io", "-c", "chattr -P", "-c", "chproj 0", owner).Run()
	}
	t.Cleanup(clear)

	free, bsize := g4Bavail(t, owner)
	if fleet := g4FleetCapacity(p, workspace); fleet != nil {
		t.Fatalf("fleet_capacity refused under the owner quota: %v", fleet)
	}
	if space := checkpointSpace(p, false); space == nil {
		t.Fatalf("checkpointSpace passed under the owner quota (owner Bavail %d bytes)", free*bsize)
	}
	// The helper's records go into existing subdirectories: untagged, and not
	// limited even above the project limit.
	intent := filepath.Join(journal, "op.resume-intent.json")
	if e := os.WriteFile(intent, make([]byte, (limit+8)<<20), 0600); e != nil {
		t.Fatalf("a write in an existing subdirectory under the quota: %v", e)
	}
	if got := g4ProjectOf(t, intent); got != 0 {
		t.Fatalf("intent projid %d", got)
	}
	// A new direct child is tagged and limited.
	child := filepath.Join(owner, "new-child")
	if e := os.WriteFile(child, nil, 0600); e != nil {
		t.Fatal(e)
	}
	if got := g4ProjectOf(t, child); got != g4ProjectID {
		t.Fatalf("new direct child projid %d", got)
	}
	os.Remove(child)

	clear()
	if space := checkpointSpace(p, false); space != nil {
		t.Fatalf("checkpointSpace still refuses after clearing: %v", space)
	}
	if after := g4Run(t, "xfs_io", "-r", "-c", "stat", owner); after != before {
		t.Fatalf("owner inode flags/projid not restored:\n%s\n---\n%s", before, after)
	}
	t.Logf("owner quota %d MiB: fleet_capacity passed, checkpointSpace refused; records in existing subdirectories untagged; owner fsxattr restored", limit)
}

// g4FleetFixture lays out, on the given XFS directory, what the installed
// helper holds after F.1: a PersistentFleet whose workspace is a directory on
// the filesystem (G3: the mount is the installer data_dir, its parent), one
// fleet machine directory <workspace>/fleet/<owner> with a suspended source
// checkpoint (suspend intent and receipt, manifest, ownership source_exited
// revision 1, sparse payloads with their real digests), and the resume command
// F.3 delivers.
func g4FleetFixture(t *testing.T, root string) (*PersistentFleet, ResumeCommand, string) {
	t.Helper()
	ws := filepath.Join(root, "workspace")
	fleetDir := filepath.Join(ws, "fleet")
	if e := os.MkdirAll(fleetDir, 0700); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	c, manifest, resume := checkpointCommandFixture()
	if raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		c.Compatibility.HostBootID = strings.TrimSpace(string(raw))
		resume.CurrentCompatibility = c.Compatibility
	}
	hash := strings.Repeat("b", 64)
	base := Profile{Workspace: ws, Kernel: Artifact{SHA256: hash}, RootFS: Artifact{SHA256: hash}, DataDisk: Artifact{SHA256: hash}, Firecracker: Artifact{SHA256: hash}, Jailer: Artifact{SHA256: hash}}
	owner := c.Source.DiskOwnerOperationID
	limits := FleetLimits{UIDBase: 100000, GIDBase: 100000, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 1 << 20}
	entry := fleetEntry{Version: 1, OperationID: owner, Owner: owner, CommandSHA256: c.Source.StartCommandSHA256, ProfileSHA256: profileHash(base), RuntimeProfile: cloneRuntimeProfile(&c.Resources), RuntimeProfileSHA256: c.Resources.SHA256(), RuntimeUID: limits.UIDBase, RuntimeGID: limits.GIDBase, NetworkMode: "isolated_no_nic"}
	if e := writeExclusive(fleetDir, owner+".json", entry); e != nil {
		t.Fatal(e)
	}
	// The member profile exactly as PersistentFleet.manager derives it (fleet.go).
	p := base
	p.RuntimeProfile = cloneRuntimeProfile(entry.RuntimeProfile)
	p.RuntimeProfileSHA256 = entry.RuntimeProfileSHA256
	p.Workspace = filepath.Join(fleetDir, owner)
	p.UID, p.GID = entry.RuntimeUID, entry.RuntimeGID
	p.PersistentNetworkMode = entry.NetworkMode
	p.networkWorkspace = ws
	journals := filepath.Join(p.Workspace, "persistent-checkpoints")
	store := filepath.Join(p.Workspace, "checkpoint-artifacts")
	for _, d := range []string{p.Workspace, journals, store, filepath.Join(store, c.CheckpointID)} {
		if e := os.Mkdir(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	// Sparse payloads with their real digests: the store verifies all four
	// before it reads the ownership record (manager_ownership).
	for _, item := range []struct {
		name string
		a    *checkpoint.Artifact
	}{{checkpoint.RootFileName, &manifest.Artifacts.Root}, {checkpoint.DataFileName, &manifest.Artifacts.Data}, {checkpoint.MemoryFileName, &manifest.Artifacts.Memory}, {checkpoint.StateFileName, &manifest.Artifacts.State}} {
		path := filepath.Join(store, c.CheckpointID, item.name)
		transitionSparseFile(t, path, item.a.Bytes, 0600)
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		sum := sha256.Sum256(raw)
		item.a.SHA256 = hex.EncodeToString(sum[:])
	}
	c.Source.ProfileSHA256 = profileHash(p)
	manifest.Compatibility = c.Compatibility
	manifest.Source = c.ManifestSource()
	resume.Manifest = manifest
	resume.ManifestSHA256 = manifest.SHA256()
	resume.ProfileSHA256 = profileHash(p)
	receipt := SuspendResult{Version: 1, Command: c, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(c.Source.StartOperationID, c.Source.StartCommandSHA256, c.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("b", 64), ExitedAt: manifest.CreatedAt.Add(time.Second)}, CompletedAt: resume.IssuedAt}
	if e := writeExclusive(journals, c.Source.SuspendOperationID+".suspend-intent.json", c); e != nil {
		t.Fatal(e)
	}
	if e := writeExclusive(journals, c.Source.SuspendOperationID+".suspended.json", receipt); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(manifest.Canonical())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(store, c.CheckpointID, "manifest.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	writeFixturePublicationProvenance(t, store, manifest)
	raw, _ = json.Marshal(checkpoint.Ownership{Version: 1, CheckpointID: c.CheckpointID, ManifestSHA256: manifest.SHA256(), Revision: 1, Phase: "source_exited", SourceExit: &receipt.SourceExit})
	if e = os.WriteFile(filepath.Join(store, c.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	m := &PersistentManager{ctx: context.Background(), p: p}
	f := &PersistentFleet{ctx: context.Background(), p: base, dir: fleetDir, limits: limits, managers: map[string]*PersistentManager{owner: m}}
	t.Cleanup(func() {
		for _, file := range []*os.File{m.lock, f.runtimeLock} {
			if file != nil {
				file.Close()
			}
		}
	})
	return f, resume, p.Workspace
}

func g4Children(t *testing.T, dir string) []string {
	t.Helper()
	entries, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// G4b: the real PersistentFleet.Resume (fleet_capacity, alias, manager claim
// and intent, backend admission) under the F.2 owner-directory quota, on a real
// prjquota XFS laid out as G3 installs it. Only the host compatibility observer
// is substituted (no KVM-capable x86 host is needed); every other stage is the
// product code. The control, on an identical fixture without the quota, passes
// checkpointSpace and stops at the store's payload check instead. After the
// clear, never-launched retirement accepts the attempt the fault left.
func TestG4FleetResumeUnderOwnerQuotaIsClaimedNeverLaunched(t *testing.T) {
	root := g4Root(t, "AGENTS_CLOUD_G4_XFS_PQUOTA_ROOT")
	for _, tool := range []string{"xfs_io", "xfs_quota"} {
		if _, e := exec.LookPath(tool); e != nil {
			t.Skip(tool + " is not on PATH")
		}
	}
	run := func(f *PersistentFleet, c ResumeCommand) (error, int) {
		calls := 0
		_, e := f.resume(context.Background(), c, func(context.Context, Profile) (checkpoint.Compatibility, error) {
			calls++
			return c.CurrentCompatibility, nil
		})
		return e, calls
	}
	stageOf := func(e error) string {
		var failure *CheckpointResumeFailure
		if !errors.As(e, &failure) {
			return ""
		}
		return failure.Stage
	}

	t.Run("control_without_quota_passes_checkpointSpace", func(t *testing.T) {
		f, c, owner := g4FleetFixture(t, filepath.Join(root, "control"))
		e, calls := run(f, c)
		// Without KVM and real binaries the backend fails later, but only after
		// checkpointSpace passed and the copy began: its directory exists.
		if e == nil || calls != 2 {
			t.Fatalf("control: stage %q, calls %d: %v", stageOf(e), calls, e)
		}
		if _, err := os.Lstat(filepath.Join(owner, "persistent-disks", c.Identity.OperationID)); err != nil {
			t.Fatalf("control did not reach the copy (stage %q: %v): %v", stageOf(e), e, err)
		}
		t.Logf("control: past checkpointSpace into the copy, then stage %q: %v", stageOf(e), e)
	})

	f, c, owner := g4FleetFixture(t, filepath.Join(root, "fault"))
	need := uint64(c.Manifest.Resources.MemoryMiB+c.Manifest.Resources.DiskMiB+64) << 20
	children := g4Children(t, owner)
	before := g4Run(t, "xfs_io", "-r", "-c", "stat", owner)
	id := strconv.Itoa(g4ProjectID)
	g4Run(t, "xfs_io", "-c", "chproj "+id, "-c", "chattr +P", owner)
	g4Run(t, "xfs_quota", "-x", "-c", "limit -p bhard="+strconv.FormatUint((need>>20)/2, 10)+"m "+id, root)
	clear := func() {
		exec.Command("xfs_quota", "-x", "-c", "limit -p bsoft=0 bhard=0 "+id, root).Run()
		exec.Command("xfs_io", "-c", "chattr -P", "-c", "chproj 0", owner).Run()
	}
	t.Cleanup(clear)

	e, calls := run(f, c)
	if stageOf(e) != "backend_start" || !errors.Is(e, ErrRecoveryRequired) || calls != 2 {
		t.Fatalf("faulted resume: stage %q, calls %d: %v", stageOf(e), calls, e)
	}
	// Claimed, never launched: the ownership claim and the intent, nothing else.
	store, e := checkpoint.OpenReader(filepath.Join(owner, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	claimed, e := store.Ownership(context.Background(), c.Manifest.CheckpointID, c.ManifestSHA256)
	store.Close()
	if e != nil || claimed.Phase != "resume_claimed" || claimed.Revision != 2 || claimed.Resume == nil || *claimed.Resume != c.ResumeIdentity() || claimed.Runtime != nil {
		t.Fatalf("ownership after the faulted resume: %+v %v", claimed, e)
	}
	journals := filepath.Join(owner, "persistent-checkpoints")
	raw, e := readJournalMode(filepath.Join(journals, c.Identity.OperationID+".resume-intent.json"), true)
	var intent ResumeCommand
	if e != nil || decode(raw, &intent) != nil || intent.SHA256() != c.SHA256() {
		t.Fatalf("resume intent: %v", e)
	}
	if e = retirementAbsent(owner, c.Identity.OperationID); e != nil {
		t.Fatalf("prepared, launched or terminal evidence for the attempt: %v", e)
	}
	if _, e = os.Lstat(filepath.Join(owner, "persistent-disks", c.Identity.OperationID)); !os.IsNotExist(e) {
		t.Fatalf("copy directory for the attempt: %v", e)
	}
	if got := g4Children(t, owner); strings.Join(got, ",") != strings.Join(children, ",") {
		t.Fatalf("owner directory children changed under the quota: %v -> %v", children, got)
	}
	if _, e = os.Lstat(filepath.Join(f.dir, c.Identity.OperationID+".json")); e != nil {
		t.Fatalf("fleet alias for the attempt: %v", e)
	}
	// Only the owner directory inode carries the project: one inode, no blocks
	// written under the quota.
	report := g4Run(t, "xfs_quota", "-x", "-c", "report -p -b -i -N -n", root)
	for _, line := range strings.Split(report, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "#"+id {
			continue
		}
		// #id blocks bsoft bhard bwarn [grace] inodes isoft ihard iwarn [grace]
		inodes := ""
		for i, field := range fields {
			if strings.HasPrefix(field, "[") && i+1 < len(fields) {
				inodes = fields[i+1]
				break
			}
		}
		if fields[1] != "0" || inodes != "1" {
			t.Fatalf("project %s usage under the fault (want 0 blocks, 1 inode): %q", id, line)
		}
	}

	clear()
	if after := g4Run(t, "xfs_io", "-r", "-c", "stat", owner); after != before {
		t.Fatalf("owner fsxattr not restored:\n%s\n---\n%s", before, after)
	}
	if strings.Contains(g4Run(t, "xfs_quota", "-x", "-c", "report -p -b -i -N -n", root), "#"+id+" ") {
		t.Fatal("project still in the quota report after the clear")
	}

	// F.4 on the host: never-launched retirement admits and completes on this attempt.
	helperDir := filepath.Join(root, "helper")
	if e = os.Mkdir(helperDir, 0700); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(helperDir) })
	helper := filepath.Join(helperDir, "historical-node-agent")
	helperBytes := []byte("audited fixture helper")
	if e = os.WriteFile(helper, helperBytes, 0700); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(helperBytes)
	r, _ := retirementFixture(c, *claimed.SourceExit)
	r.ExpectedOwnership = claimed
	r.IssuedAt = time.Now().UTC()
	r.HistoricalHelperSHA256 = hex.EncodeToString(sum[:])
	if e = f.ConfigureCheckpointResumeRetirementPolicy(CheckpointResumeRetirementPolicy{Version: 1, Contract: "prepare-ownership-before-start-v1", HistoricalHelperPath: helper, HistoricalHelperSHA256: r.HistoricalHelperSHA256, HistoricalProvenanceSHA256: r.HistoricalProvenanceSHA256}); e != nil {
		t.Fatal(e)
	}
	execution := prepareClaimedFixture(t, f, r)
	result, e := f.RetireCheckpointResume(context.Background(), execution)
	if e != nil || !result.ValidFor(r) {
		t.Fatalf("retirement of the faulted attempt: %v", e)
	}
	if checkpointResumeFence(journals, c.Identity.OperationID) == nil {
		t.Fatal("the faulted attempt is not fenced after retirement")
	}
	t.Logf("faulted resume stopped at backend_start after the claim (resume_claimed revision 2, intent, no copy/prepared/launched); control reached the copy; retirement retained %d MiB", result.RetainedDiskMiB)
}
