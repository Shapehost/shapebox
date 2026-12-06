//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func ordinaryCleanupDiskFixture(t *testing.T) (*PersistentFleet, OrdinaryResumeCleanupCommand) {
	t.Helper()
	f, disposal := ordinaryDisposalDiskFixture(t, func(f *PersistentFleet, c OrdinaryResumeRecoveryCommand) {
		m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
		id := c.Resume.Manifest.Source.DiskOwnerOperationID
		p, err := readPersistentPrepared(m.p.Workspace, id)
		if err != nil {
			t.Fatal(err)
		}
		jail := filepath.Join(m.p.Workspace, "persistent-disks", id, "jails", "firecracker", id, "root")
		p.RootSize = c.Prepared.RootSize
		p.DataSize = c.Prepared.DataSize
		if err = os.Truncate(filepath.Join(jail, "root.ext4"), p.RootSize); err != nil {
			t.Fatal(err)
		}
		if err = os.Truncate(filepath.Join(jail, "data.ext4"), p.DataSize); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(p)
		if err = os.WriteFile(filepath.Join(m.p.Workspace, "persistent-ownership", id+".prepared.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	})
	e := prepareOrdinaryDisposalDisk(t, f, disposal)
	result, err := f.ExecuteOrdinaryResumeDisposal(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	m := f.managers[disposal.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID]
	g, err := readCheckpointProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	resume := disposal.Recovery.Command.Resume
	suspended := g.suspended[resume.Manifest.Source.SuspendOperationID]
	entry, err := OrdinaryResumeCleanupChainEntryFor(suspended, resume, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := OrdinaryResumeCleanupCommand{Version: 1, OperationID: strings.Repeat("1f", 16), Disposal: result, HelperSHA256: disposal.HelperSHA256, IssuedAt: time.Now().UTC(), StartOperationID: resume.Manifest.Source.StartOperationID, StartCommandSHA256: resume.Manifest.Source.StartCommandSHA256, DiskOwnerOperationID: resume.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: resume.Manifest.Source.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: resume.Manifest.CheckpointID, ManifestSHA256: resume.ManifestSHA256}}, ChainSHA256: OrdinaryResumeCleanupChainSHA256([]OrdinaryResumeCleanupChainEntry{entry})}
	status := observationFixture()
	status.OperationID = c.StartOperationID
	status.CommandSHA256 = c.StartCommandSHA256
	status.ProfileSHA256 = c.ProfileSHA256
	status.RuntimeProfile = &resume.Manifest.Resources
	status.RuntimeProfileSHA256 = resume.Manifest.Resources.SHA256()
	status.StartedAt = resume.Manifest.CreatedAt.Add(-time.Second)
	if !status.ValidObservation() || !status.StartedSuccessfully() {
		t.Fatal("original started fixture")
	}
	persistent := filepath.Join(m.p.Workspace, "persistent")
	if err = os.MkdirAll(persistent, 0700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(status)
	if err = os.WriteFile(filepath.Join(persistent, c.StartOperationID+".started.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if !c.Valid() {
		t.Fatalf("cleanup fixture invalid op=%s start=%s owner=%s suspend=%s gen=%d", c.OperationID, c.StartOperationID, c.DiskOwnerOperationID, resume.Manifest.Source.SuspendOperationID, resume.Manifest.Source.Generation)
	}
	return f, c
}
func prepareOrdinaryCleanupDisk(t *testing.T, f *PersistentFleet, c OrdinaryResumeCleanupCommand, repair ...OrdinaryResumeCleanupRepair) OrdinaryResumeCleanupExecution {
	t.Helper()
	now := time.Now().UTC()
	q := OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	if len(repair) > 0 {
		q.Repair = repair[0]
	}
	p, err := f.PrepareOrdinaryResumeCleanup(context.Background(), q)
	if err != nil {
		t.Fatal("prepare cleanup", err)
	}
	return OrdinaryResumeCleanupExecution{Command: c, Preparation: p}
}
func TestOrdinaryCleanupProtectedRemoval(t *testing.T) {
	f, c := ordinaryCleanupDiskFixture(t)
	m := f.managers[c.DiskOwnerOperationID]
	root, err := unix.Open(m.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(root)
	chain, err := ordinaryCleanupAuthority(context.Background(), root, m, c)
	if err != nil {
		t.Fatal("chain", err)
	}
	if err = ordinaryCleanupAbsent(context.Background(), m.p, c, chain); err != nil {
		t.Fatal("absence", err)
	}
	if len(chain.Suspended) == 0 {
		t.Fatal("cleanup chain has no suspended generation")
	}
	for _, pid := range liveFixturePIDs(t) {
		live := chain
		live.Suspended = append([]SuspendResult(nil), chain.Suspended...)
		live.Suspended[len(live.Suspended)-1].SourceExit.Runtime.PID = pid
		if err = ordinaryCleanupAbsent(context.Background(), m.p, c, live); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("live suspended runtime PID %d accepted: %v", pid, err)
		}
	}
	plan, _, err := buildOrdinaryCleanupPlan(context.Background(), root, m.p, c, chain)
	if err != nil {
		t.Fatalf("plan %v totals=%+v root/data=%d/%d shards=%d", err, plan.Amounts, c.Disposal.Command.Recovery.Command.Prepared.RootSize, c.Disposal.Command.Recovery.Command.Prepared.DataSize, len(plan.Shards))
	}
	e := prepareOrdinaryCleanupDisk(t, f, c)
	result, err := f.ExecuteOrdinaryResumeCleanup(context.Background(), e)
	if err != nil || !e.AcceptsResult(result) {
		t.Fatal("execute", err)
	}
	replay, found, err := f.LookupOrdinaryResumeCleanup(context.Background(), c)
	if err != nil || !found || replay.SHA256() != result.SHA256() {
		t.Fatal("lookup", found, err)
	}
	graph, err := readCheckpointProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	if _, done, err := ordinaryCleanupCompleted(context.Background(), m.p, graph); err != nil || !done {
		t.Fatal("local hold completion", err)
	}
	fleetPath := filepath.Join(t.TempDir(), "fleet")
	if err = os.Mkdir(fleetPath, 0700); err != nil {
		t.Fatal(err)
	}
	installedPath := filepath.Join(fleetPath, c.DiskOwnerOperationID)
	if err = os.Rename(m.p.Workspace, installedPath); err != nil {
		t.Fatal(err)
	}
	history, err := VerifyOrdinaryCleanedCheckpointHistory(context.Background(), installedPath)
	if err != nil || len(history.RecoveredLaunched) != 1 || len(history.Unlaunched) != 0 || len(history.CheckpointResumed) != 0 {
		t.Fatal("typed drain history", err)
	}
	if _, ok := history.Operations[c.Disposal.Command.Recovery.Command.Resume.Identity.OperationID]; ok {
		t.Fatal("fabricated acknowledged resume")
	}
	if history.Operations[c.StartOperationID].StartedAt != c.Disposal.Command.Recovery.Command.Resume.Manifest.CreatedAt.Add(-time.Second) {
		t.Fatal("original start time changed")
	}
	for _, family := range []string{"persistent-disks", "checkpoint-artifacts", "checkpoint-captures", "ordinary-resume-quarantine"} {
		foreign := filepath.Join(installedPath, family, strings.Repeat("3f", 16))
		if err = os.MkdirAll(foreign, 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(foreign, "payload"), []byte("unrelated retained bytes"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = VerifyOrdinaryCleanedCheckpointHistory(context.Background(), installedPath); err == nil {
			t.Fatal("foreign parent sibling accepted", family)
		}
		if err = os.RemoveAll(foreign); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = VerifyOrdinaryCleanedCheckpointHistory(context.Background(), installedPath); err != nil {
		t.Fatal("restored exact parents", err)
	}
	// CKP-110 follow-up (coordinator 2026-12-06: drains unchanged): the drain
	// still reads a collected pin without its publication record as
	// unpublished, and never writes the record back. Only the strict store
	// paths refuse a missing record.
	aside := t.TempDir()
	for _, pin := range c.Checkpoints {
		record := filepath.Join(installedPath, "checkpoint-artifacts", pin.CheckpointID+".provenance.json")
		if err = os.Rename(record, filepath.Join(aside, pin.CheckpointID)); err != nil {
			t.Fatal(err)
		}
		if _, err = VerifyOrdinaryCleanedCheckpointHistory(context.Background(), installedPath); err != nil {
			t.Fatal("collected pin without its record refused", pin.CheckpointID, err)
		}
		if _, err = os.Lstat(record); !os.IsNotExist(err) {
			t.Fatal("drain wrote back the record", pin.CheckpointID, err)
		}
		if err = os.Rename(filepath.Join(aside, pin.CheckpointID), record); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = VerifyOrdinaryCleanedCheckpointHistory(context.Background(), installedPath); err != nil {
		t.Fatal("restored records", err)
	}
	if binary := os.Getenv("AGENTS_CLOUD_DRAIN_TEST_BINARY"); binary != "" {
		if !filepath.IsAbs(binary) {
			t.Fatal("absolute drain test binary required")
		}
		command := exec.Command(binary, "-test.run", "^TestOrdinaryCleanupDrainFixture$", "-test.v", "-test.count=1")
		command.Env = append(os.Environ(), "AGENTS_CLOUD_DRAIN_FIXTURE_WORKSPACE="+installedPath)
		output, err := command.CombinedOutput()
		t.Logf("serviceinstall drain fixture: %s", output)
		if err != nil {
			t.Fatal("serviceinstall drain fixture", err)
		}
	}

}

func reopenOrdinaryCleanupFixture(t *testing.T, f *PersistentFleet, c OrdinaryResumeCleanupCommand) *PersistentFleet {
	t.Helper()
	m := f.managers[c.DiskOwnerOperationID]
	if m.lock != nil {
		if err := m.lock.Close(); err != nil {
			t.Fatal(err)
		}
		m.lock = nil
	}
	ctx := context.Background()
	next := &PersistentManager{ctx: ctx, p: m.p}
	return &PersistentFleet{ctx: ctx, p: f.p, dir: f.dir, managers: map[string]*PersistentManager{c.DiskOwnerOperationID: next}, limits: FleetLimits{UIDBase: m.p.UID, GIDBase: m.p.GID}}
}
func TestOrdinaryCleanupFreshHelperRepair(t *testing.T) {
	for _, point := range []string{"execution_intent_published", "plan_published", "checkpoint_collected", "capture_removed", "original_root_removed", "original_removed", "receipt_published"} {
		t.Run(point, func(t *testing.T) {
			f, c := ordinaryCleanupDiskFixture(t)
			e := prepareOrdinaryCleanupDisk(t, f, c)
			boundary := point
			if point == "checkpoint_collected" {
				boundary += "_" + c.Checkpoints[0].CheckpointID
			}
			if point == "capture_removed" {
				boundary = "tree_removed_capture_" + c.Checkpoints[0].CheckpointID
			}
			if point == "original_removed" {
				boundary = "tree_removed_original_" + c.DiskOwnerOperationID
			}
			if point == "original_root_removed" {
				boundary = "after_unlink_original_" + c.DiskOwnerOperationID + "_" + filepath.Join("jails", "firecracker", c.DiskOwnerOperationID, "root", "root.ext4")
			}
			_, err := f.executeOrdinaryResumeCleanup(context.Background(), e, func(stage string) error {
				if stage == boundary {
					return ErrRecoveryRequired
				}
				return nil
			})
			if err == nil {
				t.Fatal("interruption missing")
			}
			f = reopenOrdinaryCleanupFixture(t, f, c)
			r, found, err := f.LookupOrdinaryResumeCleanup(context.Background(), c)
			if err != nil {
				t.Fatal("fresh lookup", err)
			}
			if point == "receipt_published" {
				if !found || !e.AcceptsResult(r) {
					t.Fatal("lost committed receipt")
				}
				return
			}
			if found {
				t.Fatal("partial completed")
			}
			progress, err := f.InspectOrdinaryResumeCleanup(context.Background(), c)
			if err != nil || progress.LastExecutionSHA256 != e.SHA256() {
				t.Fatal("progress", err)
			}
			now := time.Now().UTC()
			if _, err = f.PrepareOrdinaryResumeCleanup(context.Background(), OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}); err == nil {
				t.Fatal("implicit retry")
			}
			retry := prepareOrdinaryCleanupDisk(t, f, c, OrdinaryResumeCleanupRepair{Generation: 2, OperationID: strings.Repeat("2f", 16), PriorExecutionSHA256: e.SHA256()})
			r, err = f.ExecuteOrdinaryResumeCleanup(context.Background(), retry)
			if err != nil || !retry.AcceptsResult(r) {
				t.Fatal("repair", err)
			}
			f = reopenOrdinaryCleanupFixture(t, f, c)
			replay, found, err := f.LookupOrdinaryResumeCleanup(context.Background(), c)
			if err != nil || !found || replay.SHA256() != r.SHA256() {
				t.Fatal("fresh final lookup", err)
			}
		})
	}
}

func TestOrdinaryCleanupRefusesChangedEvidence(t *testing.T) {
	for _, kind := range []string{"chain", "unsupported_lineage", "replaced_original", "foreign_entry"} {
		t.Run(kind, func(t *testing.T) {
			f, c := ordinaryCleanupDiskFixture(t)
			m := f.managers[c.DiskOwnerOperationID]
			now := time.Now().UTC()
			q := OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			if kind == "chain" {
				q.Command.ChainSHA256 = strings.Repeat("f", 64)
				if _, err := f.PrepareOrdinaryResumeCleanup(context.Background(), q); err == nil {
					t.Fatal("changed chain")
				}
				return
			}
			if kind == "unsupported_lineage" {
				if err := os.Mkdir(filepath.Join(m.p.Workspace, "persistent-lineage"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(m.p.Workspace, "persistent-lineage", "unknown.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := f.PrepareOrdinaryResumeCleanup(context.Background(), q); err == nil {
					t.Fatal("unsupported lineage")
				}
				return
			}
			e := prepareOrdinaryCleanupDisk(t, f, c)
			jail := filepath.Join(m.p.Workspace, "persistent-disks", c.DiskOwnerOperationID, "jails", "firecracker", c.DiskOwnerOperationID, "root")
			if kind == "replaced_original" {
				path := filepath.Join(jail, "root.ext4")
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(path + ".old"); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(filepath.Join(jail, "foreign"), []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.ExecuteOrdinaryResumeCleanup(context.Background(), e); err == nil {
				t.Fatal("changed tree accepted")
			}
			if _, err := os.Stat(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Checkpoints[0].CheckpointID)); err != nil {
				t.Fatal("checkpoint removed before complete prevalidation", err)
			}
		})
	}
}
func TestOrdinaryCleanupCancelledFinalReceiptNeedsRepair(t *testing.T) {
	f, c := ordinaryCleanupDiskFixture(t)
	e := prepareOrdinaryCleanupDisk(t, f, c)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := f.executeOrdinaryResumeCleanup(ctx, e, func(stage string) error {
		if stage == "before_completion_time" {
			cancel()
		}
		return nil
	}); err == nil {
		t.Fatal("cancelled receipt published")
	}
	if _, found, err := f.LookupOrdinaryResumeCleanup(context.Background(), c); err != nil || found {
		t.Fatal("expired attempt committed", found, err)
	}
	retry := prepareOrdinaryCleanupDisk(t, f, c, OrdinaryResumeCleanupRepair{Generation: 1, OperationID: strings.Repeat("2f", 16), PriorExecutionSHA256: e.SHA256()})
	if r, err := f.ExecuteOrdinaryResumeCleanup(context.Background(), retry); err != nil || !retry.AcceptsResult(r) {
		t.Fatal("post-removal repair", err)
	}
}

type ordinaryCleanupCrashInput struct {
	RootProfile    Profile                      `json:"root_profile"`
	OwnerProfile   Profile                      `json:"owner_profile"`
	FleetDirectory string                       `json:"fleet_directory"`
	Command        OrdinaryResumeCleanupCommand `json:"command"`
	Boundary       string                       `json:"boundary"`
}

func TestOrdinaryCleanupCrashChild(t *testing.T) {
	path := os.Getenv("AGENTS_ORDINARY_CLEANUP_CRASH_FIXTURE")
	if path == "" {
		t.Skip("subprocess only")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var input ordinaryCleanupCrashInput
	if json.Unmarshal(raw, &input) != nil {
		t.Fatal("invalid child input")
	}
	ctx := context.Background()
	m := &PersistentManager{ctx: ctx, p: input.OwnerProfile}
	f := &PersistentFleet{ctx: ctx, p: input.RootProfile, dir: input.FleetDirectory, managers: map[string]*PersistentManager{input.Command.DiskOwnerOperationID: m}, limits: FleetLimits{UIDBase: m.p.UID, GIDBase: m.p.GID}}
	e := prepareOrdinaryCleanupDisk(t, f, input.Command)
	armJournalDeath(t)
	_, err = f.executeOrdinaryResumeCleanup(ctx, e, func(stage string) error {
		if stage == input.Boundary {
			os.Exit(42)
		}
		return nil
	})
	t.Fatal("crash boundary missing", err)
}
func TestOrdinaryCleanupSubprocessRepair(t *testing.T) {
	for _, point := range []string{"execution_intent_published", "checkpoint_collected", "original_root_removed", "receipt_published"} {
		t.Run(point, func(t *testing.T) {
			f, c := ordinaryCleanupDiskFixture(t)
			m := f.managers[c.DiskOwnerOperationID]
			if m.lock != nil {
				if err := m.lock.Close(); err != nil {
					t.Fatal(err)
				}
				m.lock = nil
			}
			boundary := point
			if point == "checkpoint_collected" {
				boundary += "_" + c.Checkpoints[0].CheckpointID
			}
			if point == "original_root_removed" {
				boundary = "after_unlink_original_" + c.DiskOwnerOperationID + "_" + filepath.Join("jails", "firecracker", c.DiskOwnerOperationID, "root", "root.ext4")
			}
			input := ordinaryCleanupCrashInput{f.p, m.p, f.dir, c, boundary}
			raw, _ := json.Marshal(input)
			path := filepath.Join(t.TempDir(), "crash.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			child := exec.Command(executable, "-test.run", "^TestOrdinaryCleanupCrashChild$", "-test.v", "-test.count=1")
			child.Env = append(os.Environ(), "AGENTS_ORDINARY_CLEANUP_CRASH_FIXTURE="+path)
			output, err := child.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 42 {
				t.Fatalf("child boundary %v %s", err, output)
			}
			result, found, err := f.LookupOrdinaryResumeCleanup(context.Background(), c)
			if err != nil {
				t.Fatal("postdeath lookup", err)
			}
			if point == "receipt_published" {
				if !found || !result.ValidFor(c) {
					t.Fatal("lost receipt")
				}
				return
			}
			if found {
				t.Fatal("partial deletion completed")
			}
			progress, err := f.InspectOrdinaryResumeCleanup(context.Background(), c)
			if err != nil || !progress.ExecutionPresent {
				t.Fatal("postdeath progress", err)
			}
			retry := prepareOrdinaryCleanupDisk(t, f, c, OrdinaryResumeCleanupRepair{Generation: 2, OperationID: strings.Repeat("2f", 16), PriorExecutionSHA256: progress.LastExecutionSHA256})
			result, err = f.ExecuteOrdinaryResumeCleanup(context.Background(), retry)
			if err != nil || !retry.AcceptsResult(result) {
				t.Fatal("postdeath repair", err)
			}
		})
	}
}

func TestOrdinaryCleanupProgressBounds(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root protected fixture")
	}
	dir := t.TempDir()
	root, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(root)
	c, execution, _ := ordinaryCleanupFixture()
	for i := 1; i < 1024; i++ {
		c.Checkpoints = append(c.Checkpoints, CheckpointPin{CheckpointID: fmt.Sprintf("%032x", i), ManifestSHA256: strings.Repeat("a", 64)})
	}
	sort.Slice(c.Checkpoints, func(i, j int) bool { return c.Checkpoints[i].CheckpointID < c.Checkpoints[j].CheckpointID })
	if !c.Valid() {
		t.Fatal("max command")
	}
	execution.Command = c
	execution.Preparation.CommandSHA256 = c.SHA256()
	execution.Preparation.Amounts.CheckpointCount = 1024
	execution.Preparation.Amounts.SourceCopyCount = 1023
	plan := ordinaryCleanupPlan{Version: 1, CommandSHA256: c.SHA256(), ChainSHA256: c.ChainSHA256, Amounts: execution.Preparation.Amounts}
	shards := []ordinaryCleanupShard{}
	for i, pin := range c.Checkpoints {
		shards = append(shards, ordinaryCleanupShard{Version: 1, Kind: "checkpoint", ID: pin.CheckpointID}, ordinaryCleanupShard{Version: 1, Kind: "capture", ID: pin.CheckpointID})
		if i < 1023 {
			shards = append(shards, ordinaryCleanupShard{Version: 1, Kind: "source", ID: fmt.Sprintf("%032x", 5000+i)})
		}
	}
	shards = append(shards, ordinaryCleanupShard{Version: 1, Kind: "original", ID: c.DiskOwnerOperationID})
	// Maximum-sized durable metadata fixture only: absent object inventories do
	// not assert that any checkpoint or source has actually been collected.
	for _, shard := range shards {
		hash := ordinaryCleanupHash("agents-cloud/ordinary-cleanup-shard/v1", shard)
		plan.Shards = append(plan.Shards, ordinaryCleanupShardRef{Kind: shard.Kind, ID: shard.ID, SHA256: hash})
		if err = ordinaryCleanupWrite(root, ordinaryCleanupShardName(c, shard.Kind, shard.ID), shard); err != nil {
			t.Fatal(err)
		}
	}
	if !plan.validFor(c) {
		t.Fatal("maximum aggregate plan")
	}
	execution.Preparation.PlanSHA256 = ordinaryCleanupHash("agents-cloud/ordinary-cleanup-plan/v1", plan)
	if !execution.Valid() {
		t.Fatal("max execution")
	}
	if err = ordinaryCleanupWrite(root, ordinaryCleanupExecutionName(c.OperationID, 0), ordinaryCleanupExecutionIntent{Version: 1, Execution: execution}); err != nil {
		t.Fatal(err)
	}
	if err = ordinaryCleanupWrite(root, c.OperationID+".plan.json", plan); err != nil {
		t.Fatal(err)
	}
	progress, err := ordinaryCleanupProgressAt(root, c)
	if err != nil || !progress.ExecutionPresent || progress.LastExecutionSHA256 != execution.SHA256() {
		t.Fatal("maximum shard progress", err)
	}
	loaded, loadedShards, err := ordinaryCleanupLoadPlan(root, c)
	if err != nil || len(loadedShards) != 3072 || ordinaryCleanupHash("agents-cloud/ordinary-cleanup-plan/v1", loaded) != execution.Preparation.PlanSHA256 {
		t.Fatal("maximum lookup plan", err)
	}
	if err = ordinaryCleanupJournalInventory(root, c, loaded); err != nil {
		t.Fatal("maximum journal inventory", err)
	}
	if err = ordinaryCleanupWrite(root, "foreign.json", struct {
		Version int `json:"version"`
	}{1}); err != nil {
		t.Fatal(err)
	}
	if _, err = ordinaryCleanupProgressAt(root, c); err == nil {
		t.Fatal("foreign journal accepted")
	}
}
