//go:build linux

package hostruntime

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
	"golang.org/x/sys/unix"
)

// G4 of docs/runbooks/m5-lab02-installed-transition.md planned to create the
// claimed, never-launched ordinary resume by filling the workspace filesystem
// so that checkpointSpace refuses after ClaimResume and the intent write. The
// installed helper is a PersistentFleet (localhelper/server.go:92), whose
// Resume runs fleet_capacity before the claim (fleet_checkpoint.go:206-219):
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
// attempt's own reservation (fleet_checkpoint.go:213), no source checkpoint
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
