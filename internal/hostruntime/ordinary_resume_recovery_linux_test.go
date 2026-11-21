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
)

// Protected synthetic source journals and actual filesystem/process inspection;
// this is not an installed systemd or KVM qualification.
func ordinaryRecoveryDiskFixture(t *testing.T) (*PersistentFleet, OrdinaryResumeRecoveryCommand, string) {
	t.Helper()
	f, old, authority := currentRetirementFixture(t)
	m := f.managers[old.Resume.Manifest.Source.DiskOwnerOperationID]
	r := old.Resume
	r.MachineCommandSHA256 = strings.Repeat("9", 64)
	put := func(path string, v any) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	identity := r.ResumeIdentity()
	owner := old.ExpectedOwnership
	owner.Resume = &identity
	put(filepath.Join(m.p.Workspace, "checkpoint-artifacts", r.Manifest.CheckpointID+".ownership.json"), owner)
	put(filepath.Join(m.p.Workspace, "persistent-checkpoints", r.Identity.OperationID+".resume-intent.json"), r)
	entry := fleetEntry{Version: 1, OperationID: r.Identity.OperationID, CommandSHA256: r.SHA256(), Owner: r.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: profileHash(f.p), RuntimeUID: m.p.UID, RuntimeGID: m.p.GID, NetworkMode: "isolated_no_nic", RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256}
	put(filepath.Join(f.dir, entry.OperationID+".json"), entry)
	p := PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: r.Identity.OperationID, CommandSHA256: r.SHA256(), ProfileSHA256: r.ProfileSHA256, RuntimeProfileSHA256: r.Manifest.Resources.SHA256(), NetworkMode: r.Manifest.Source.NetworkMode, RuntimeUID: m.p.UID, RuntimeGID: m.p.GID, BootID: r.CurrentCompatibility.HostBootID, Helper: ProcessIdentity{2000999991, 42}, Cgroup: ObjectIdentity{28, 999992}, Namespace: ObjectIdentity{4, 999993}, RootSize: r.Manifest.Artifacts.Root.Bytes, DataSize: r.Manifest.Artifacts.Data.Bytes, PreparedAtUTC: r.IssuedAt.Add(time.Second)}
	p = transitionCleanupRuntimeTree(t, m.p, p, r.Manifest, true)
	if err := writePersistentPrepared(m.p.Workspace, p); err != nil {
		t.Fatal(err)
	}
	hash, _ := p.SHA256()
	launched := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: p.OperationID, PreparedSHA256: hash, Process: ProcessIdentity{2000999994, 44}, Executable: ObjectIdentity{1, 9}, LaunchedAt: p.PreparedAtUTC.Add(time.Second)}
	if err := writePersistentLaunched(m.p.Workspace, p, launched); err != nil {
		t.Fatal(err)
	}
	issued := time.Now().UTC().Add(-2 * time.Minute)
	c := OrdinaryResumeRecoveryCommand{Version: 1, OperationID: strings.Repeat("7", 32), Resume: r, ExpectedOwnership: owner, Prepared: p, Launched: launched, HistoricalHelperSHA256: old.HistoricalHelperSHA256, HistoricalProvenanceSHA256: old.HistoricalProvenanceSHA256, RecoveryHelperSHA256: old.HistoricalHelperSHA256, IssuedAt: issued, NotBefore: issued.Add(OrdinaryResumeRecoveryGrantDrain)}
	if !c.Valid() {
		t.Fatal("ordinary disk command invalid")
	}
	executable, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	policy := OrdinaryResumeRecoveryPolicy{Version: 1, Contract: "ordinary-launched-resume-owner-loss-v1", HistoricalHelperPath: executable, HistoricalHelperSHA256: c.HistoricalHelperSHA256, HistoricalProvenanceSHA256: c.HistoricalProvenanceSHA256, RecoveryHelperSHA256: c.RecoveryHelperSHA256}
	if err = f.ConfigureOrdinaryResumeRecoveryPolicy(policy); err != nil {
		t.Fatal(err)
	}
	return f, c, authority.public
}
func prepareOrdinaryDisk(t *testing.T, f *PersistentFleet, c OrdinaryResumeRecoveryCommand, public string) OrdinaryResumeRecoveryExecution {
	t.Helper()
	now := time.Now().UTC()
	q := OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	p, err := f.PrepareOrdinaryResumeRecovery(context.Background(), q, public)
	if err != nil {
		t.Fatal("prepare ordinary", err)
	}
	return OrdinaryResumeRecoveryExecution{Command: c, Preparation: p}
}
func TestOrdinaryRecoveryProtectedDrain(t *testing.T) {
	f, c, public := ordinaryRecoveryDiskFixture(t)
	m0 := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	if _, err := readCheckpointProjection(context.Background(), m0.p); err != nil {
		t.Fatal("fixture projection", err)
	}
	source, err := f.pinOrdinaryRecoverySource(context.Background(), c, *f.ordinaryRecoveryPolicy, public)
	if err != nil {
		t.Fatal("fixture source", err)
	}
	source.Close()
	resources, err := inspectRecoveryResources(context.Background(), m0.p, c.Prepared, c.Launched)
	if err != nil {
		t.Fatal("fixture resources", err)
	}
	resources.close()
	e := prepareOrdinaryDisk(t, f, c, public)
	r, err := f.ExecuteOrdinaryResumeRecovery(context.Background(), e)
	if err != nil || !e.AcceptsResult(r) {
		t.Fatal("execute ordinary", err)
	}
	replay, found, err := f.LookupOrdinaryResumeRecovery(context.Background(), c)
	if err != nil || !found || replay.SHA256() != r.SHA256() {
		t.Fatal("lookup ordinary", found, err)
	}
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	g, err := readCheckpointProjection(context.Background(), m.p)
	if err != nil || !g.active || g.diskMiB == 0 {
		t.Fatal("terminal released holds", err)
	}
	if err = checkpointResumeFence(filepath.Join(m.p.Workspace, "persistent-checkpoints"), c.Resume.Identity.OperationID); err == nil {
		t.Fatal("old launch not fenced")
	}
}

func TestOrdinaryRecoveryCrashRepairAndReplay(t *testing.T) {
	for _, boundary := range []string{"execution_intent_published", "fence_published", "inventory_published", "resources_drained", "receipt_published"} {
		t.Run(boundary, func(t *testing.T) {
			f, c, public := ordinaryRecoveryDiskFixture(t)
			e := prepareOrdinaryDisk(t, f, c, public)
			_, err := f.executeOrdinaryResumeRecovery(context.Background(), e, func(point string) error {
				if point == boundary {
					return ErrRecoveryRequired
				}
				return nil
			})
			if err == nil {
				t.Fatal("crash hook not reached")
			}
			r, found, err := f.LookupOrdinaryResumeRecovery(context.Background(), c)
			if err != nil {
				t.Fatal("lookup interrupted", err)
			}
			if boundary == "receipt_published" {
				if !found || !e.AcceptsResult(r) {
					t.Fatal("committed result lost")
				}
				return
			}
			if found {
				t.Fatal("intent mistaken for completion")
			}
			now := time.Now().UTC()
			repair := OrdinaryResumeRecoveryRepairCommand{Version: 1, Sequence: 1, RepairID: strings.Repeat("8", 32), Command: c, PriorExecutionSHA256: e.SHA256(), IssuedAt: c.NotBefore, NotBefore: c.NotBefore.Add(OrdinaryResumeRecoveryGrantDrain)}
			request := OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: repair, Request: OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}}
			prep, err := f.PrepareOrdinaryResumeRecoveryRepair(context.Background(), request, public)
			if err != nil {
				t.Fatal("explicit repair prepare", err)
			}
			retry := OrdinaryResumeRecoveryRepairExecution{Repair: repair, Preparation: prep}
			repaired, err := f.ExecuteOrdinaryResumeRecoveryRepair(context.Background(), retry)
			if err != nil || !retry.AcceptsResult(repaired) {
				t.Fatal("explicit repair failed", err)
			}
			replay, found, err := f.LookupOrdinaryResumeRecoveryRepair(context.Background(), repair)
			if err != nil || !found || replay.SHA256() != repaired.SHA256() {
				t.Fatal("repair receipt replay", err)
			}
			if repaired.Recovery.Preparation.SessionID == e.Preparation.SessionID {
				t.Fatal("repair reused prior session")
			}

		})
	}
}
func TestOrdinaryRecoveryRefusesReplacedBacking(t *testing.T) {
	for _, name := range []string{"root.ext4", "data.ext4", "checkpoint-memory.bin", "checkpoint-state.bin"} {
		t.Run(name, func(t *testing.T) {
			f, c, public := ordinaryRecoveryDiskFixture(t)
			e := prepareOrdinaryDisk(t, f, c, public)
			m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
			path := filepath.Join(m.p.Workspace, "persistent-disks", c.Resume.Identity.OperationID, "jails", "firecracker", c.Resume.Identity.OperationID, "root", name)
			if err := os.Rename(path, path+".replacement-retained"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("replacement must remain untouched"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := f.ExecuteOrdinaryResumeRecovery(context.Background(), e); err == nil {
				t.Fatal("replacement admitted")
			}
			raw, err := os.ReadFile(path)
			if err != nil || string(raw) != "replacement must remain untouched" {
				t.Fatal("replacement changed")
			}
			if _, err = os.Stat(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".ordinary-terminal-intent.json")); !os.IsNotExist(err) {
				t.Fatal("fenced before replacement proof", err)
			}
		})
	}
}
func TestOrdinaryRecoveryRefusesLiveAndReusedPIDs(t *testing.T) {
	c, _, _ := ordinaryRecoveryFixture()
	identity, err := ownershipProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	c.Prepared.Helper = identity
	if ordinaryStrictExecutorsAbsent(c) == nil {
		t.Fatal("live helper accepted")
	}
	c.Prepared.Helper.StartTicks++
	if ordinaryStrictExecutorsAbsent(c) == nil {
		t.Fatal("reused helper PID accepted")
	}
	c.Prepared.Helper = ProcessIdentity{2000999991, 42}
	c.Launched.Process = identity
	c.Launched.Process.StartTicks++
	if ordinaryStrictExecutorsAbsent(c) == nil {
		t.Fatal("reused launched PID accepted")
	}
}
func TestOrdinaryRecoveryRejectsForeignSourceAuthority(t *testing.T) {
	f, c, public := ordinaryRecoveryDiskFixture(t)
	q := OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Minute)}
	if _, err := f.PrepareOrdinaryResumeRecovery(context.Background(), q, strings.Repeat("x", len(public))); err == nil {
		t.Fatal("foreign signature authority accepted")
	}
	// Failed preparation must release borrowed lifecycle and filesystem locks.
	e := prepareOrdinaryDisk(t, f, c, public)
	if _, err := f.ExecuteOrdinaryResumeRecovery(context.Background(), e); err != nil {
		t.Fatal("valid retry after refusal", err)
	}
}
func TestOrdinaryRecoveryRetainsBackingServiceGroup(t *testing.T) {
	f, c, public := ordinaryRecoveryDiskFixture(t)
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	path := filepath.Join(m.p.Workspace, "persistent-disks", c.Resume.Identity.OperationID, "jails", "firecracker", c.Resume.Identity.OperationID, "root", "checkpoint-memory.bin")
	// The observed lab file is root:61002,0444. A GID0 recovery process must
	// refuse this shape, not chown it to make the proof fit.
	if err := os.Chown(path, 0, 61002); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	q := OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	if _, err := f.PrepareOrdinaryResumeRecovery(context.Background(), q, public); err == nil {
		t.Fatal("foreign service group accepted")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0444 {
		t.Fatal("backing changed", err)
	}
}
