//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// This fixture seeds validated synthetic historical terminal/disposal receipts
// around real protected checkpoint payloads and retained source copies. It tests
// cleanup lineage and physical deletion, not qualification or original launch.
func ordinaryCleanupPredecessorFixture(t *testing.T, alreadyCollected bool) (*PersistentFleet, OrdinaryResumeCleanupCommand) {
	t.Helper()
	m, collect, sentinel := checkpointCollectArtifactsFixture(t, true)
	m.session = nil
	m.active = PersistentStatus{}
	if err := os.RemoveAll(filepath.Dir(sentinel)); err != nil {
		t.Fatal(err)
	}
	write := func(dir, name string, v any) {
		t.Helper()
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(dir, name), append(raw, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := collect.Resume.Command
	r.Manifest = collect.Successor.Manifest
	r.ManifestSHA256 = r.Manifest.SHA256()
	r.Identity.OperationID = strings.Repeat("6f", 16)
	r.Identity.AssignmentID = strings.Repeat("7f", 16)
	r.Identity.MachineGeneration = r.Manifest.Source.Generation + 1
	r.MachineCommandSHA256 = strings.Repeat("9", 64)
	r.IssuedAt = collect.Successor.CompletedAt.Add(time.Second)
	if !r.Valid() {
		t.Fatal("failed successor command")
	}
	c, _, terminal := ordinaryRecoveryFixture()
	c.Resume = r
	identity := r.ResumeIdentity()
	c.ExpectedOwnership = checkpoint.Ownership{Version: 1, CheckpointID: r.Manifest.CheckpointID, ManifestSHA256: r.ManifestSHA256, Revision: 2, Phase: "resume_claimed", SourceExit: &collect.Successor.SourceExit, Resume: &identity}
	p := c.Prepared
	p.OperationID = r.Identity.OperationID
	p.CommandSHA256 = r.SHA256()
	p.ProfileSHA256 = r.ProfileSHA256
	p.RuntimeProfileSHA256 = r.Manifest.Resources.SHA256()
	p.RuntimeUID = m.p.UID
	p.RuntimeGID = m.p.GID
	p.BootID = r.CurrentCompatibility.HostBootID
	p.RootSize = r.Manifest.Artifacts.Root.Bytes
	p.DataSize = r.Manifest.Artifacts.Data.Bytes
	p.Helper = ProcessIdentity{2000999991, 42}
	p.PreparedAtUTC = r.IssuedAt.Add(time.Second)
	c.Prepared = p
	c.Launched.OperationID = p.OperationID
	c.Launched.PreparedSHA256, _ = p.SHA256()
	c.Launched.Process = ProcessIdentity{2000999994, 44}
	c.Launched.LaunchedAt = p.PreparedAtUTC.Add(time.Second)
	raw, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	helper := generationDigest(raw)
	c.RecoveryHelperSHA256 = helper
	c.IssuedAt = c.Launched.LaunchedAt.Add(time.Second)
	c.NotBefore = c.IssuedAt.Add(OrdinaryResumeRecoveryGrantDrain)
	q := OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: c.NotBefore, ExpiresAt: c.NotBefore.Add(time.Minute)}
	prep := terminal.Preparation
	prep.CommandSHA256 = c.SHA256()
	prep.RequestSHA256 = q.SHA256()
	prep.Executor.HostBootID = p.BootID
	prep.Executor.HelperSHA256 = helper
	prep.Executor.ObservedAt = c.NotBefore
	prep.PreparedAt = c.NotBefore.Add(time.Second)
	prep.ExpiresAt = q.ExpiresAt
	execution := OrdinaryResumeRecoveryExecution{Command: c, Preparation: prep}
	terminal.Command = c
	terminal.Preparation = prep
	terminal.ExecutionSHA256 = execution.SHA256()
	terminal.FenceSHA256 = c.FenceSHA256()
	terminal.CompletedAt = prep.PreparedAt.Add(time.Second)
	if !terminal.ValidFor(c) {
		t.Fatalf("synthetic terminal c=%v e=%v prepared=%v launched=%v owner=%v uid=%d gid=%d profile=%v mode=%s/%s op=%s source=%s suspend=%s", c.Valid(), execution.Valid(), c.Prepared.Validate(), c.Launched.Validate(c.Prepared), c.ExpectedOwnership.ValidFor(r.Manifest), p.RuntimeUID, p.RuntimeGID, p.ProfileSHA256 == r.ProfileSHA256, p.NetworkMode, r.Manifest.Source.NetworkMode, c.OperationID, r.Manifest.Source.StartOperationID, r.Manifest.Source.SuspendOperationID)
	}
	dc, de, disposed := ordinaryDisposalFixture()
	dc.Recovery = terminal
	dc.HelperSHA256 = helper
	dc.IssuedAt = terminal.CompletedAt.Add(time.Second)
	dq := OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: dc, IssuedAt: dc.IssuedAt, ExpiresAt: dc.IssuedAt.Add(time.Minute)}
	plan := ordinaryDisposalPlan{Version: 1, Command: dc, Objects: []resumeRetirementObject{{Name: "."}}, Preserved: []resumeRetirementObject{{Name: "."}}}
	dp := de.Preparation
	dp.CommandSHA256 = dc.SHA256()
	dp.RequestSHA256 = dq.SHA256()
	dp.Executor = prep.Executor
	dp.Executor.ObservedAt = dc.IssuedAt
	dp.QuarantineSHA256 = snapshotHash(plan)
	dp.RootBytes = p.RootSize
	dp.DataBytes = p.DataSize
	dp.PreparedAt = dc.IssuedAt
	dp.ExpiresAt = dq.ExpiresAt
	de = OrdinaryResumeDisposalExecution{Command: dc, Preparation: dp}
	disposed.Command = dc
	disposed.Preparation = dp
	disposed.ExecutionSHA256 = de.SHA256()
	disposed.TerminalFenceSHA256 = terminal.FenceSHA256
	disposed.QuarantineSHA256 = dp.QuarantineSHA256
	disposed.RemovedRootBytes = p.RootSize
	disposed.RemovedDataBytes = p.DataSize
	disposed.ReleasedCopyDiskMiB = dc.CopyBudgetMiB()
	disposed.CompletedAt = dp.PreparedAt.Add(time.Second)
	if !disposed.ValidFor(dc) {
		t.Fatal("synthetic disposal", dc.Valid(), de.Valid())
	}
	journals := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	write(journals, r.Identity.OperationID+".resume-intent.json", r)
	write(journals, r.Identity.OperationID+".ordinary-terminal-intent.json", c)
	write(journals, r.Identity.OperationID+".ordinary-terminal.json", terminal)
	write(journals, r.Identity.OperationID+".ordinary-disposed.json", disposed)
	write(filepath.Join(m.p.Workspace, "checkpoint-artifacts"), r.Manifest.CheckpointID+".ownership.json", c.ExpectedOwnership)
	write(filepath.Join(m.p.Workspace, "ordinary-resume-disposals"), r.Identity.OperationID+".json", plan)
	write(filepath.Join(m.p.Workspace, "ordinary-resume-disposals"), ordinaryDisposalExecutionName(r.Identity.OperationID, 0), ordinaryDisposalExecutionIntent{Version: 1, Execution: de})
	if err = os.MkdirAll(filepath.Join(m.p.Workspace, "ordinary-resume-quarantine"), 0700); err != nil {
		t.Fatal(err)
	}
	original := p
	original.OperationID = r.Manifest.Source.DiskOwnerOperationID
	original.CommandSHA256 = collect.Target.Manifest.Source.StartCommandSHA256
	original = transitionCleanupRuntimeTree(t, m.p, original, collect.Target.Manifest, false)
	original.RootSize = p.RootSize
	original.DataSize = p.DataSize
	jail := filepath.Join(m.p.Workspace, "persistent-disks", original.OperationID, "jails", "firecracker", original.OperationID, "root")
	for name, size := range map[string]int64{"root.ext4": original.RootSize, "data.ext4": original.DataSize} {
		if err = os.Truncate(filepath.Join(jail, name), size); err != nil {
			t.Fatal(err)
		}
	}
	if err = writePersistentPrepared(m.p.Workspace, original); err != nil {
		t.Fatal(err)
	}
	// The older source fixture uses a deliberately absent PID; bind all sources
	// to exact recorded runtime identities, never a newly invented exit.
	var oldCollection *CheckpointCollectResult
	if alreadyCollected {
		result, err := m.CollectCheckpoint(context.Background(), collect)
		if err != nil {
			t.Fatal("precollection", err)
		}
		oldCollection = &result
	}
	entries := []OrdinaryResumeCleanupChainEntry{}
	first, err := OrdinaryResumeCleanupChainEntryFor(collect.Target, collect.Resume.Command, &collect.Resume, oldCollection)
	if err != nil {
		t.Fatal(err)
	}
	entries = append(entries, first)
	last, err := OrdinaryResumeCleanupChainEntryFor(collect.Successor, r, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	entries = append(entries, last)
	sort.Slice(entries, func(i, j int) bool { return entries[i].CheckpointID < entries[j].CheckpointID })
	cleanup := OrdinaryResumeCleanupCommand{Version: 1, OperationID: strings.Repeat("1f", 16), Disposal: disposed, HelperSHA256: helper, IssuedAt: time.Now().UTC(), StartOperationID: original.OperationID, StartCommandSHA256: original.CommandSHA256, DiskOwnerOperationID: original.OperationID, ProfileSHA256: r.ProfileSHA256, ChainSHA256: OrdinaryResumeCleanupChainSHA256(entries)}
	for _, entry := range entries {
		cleanup.Checkpoints = append(cleanup.Checkpoints, CheckpointPin{CheckpointID: entry.CheckpointID, ManifestSHA256: entry.ManifestSHA256})
	}
	if !cleanup.Valid() {
		t.Fatal("cleanup chain command")
	}
	fleetDir := t.TempDir()
	entry := fleetEntry{Version: 1, OperationID: r.Identity.OperationID, CommandSHA256: r.SHA256(), Owner: original.OperationID, ProfileSHA256: profileHash(m.p), RuntimeUID: m.p.UID, RuntimeGID: m.p.GID, NetworkMode: "isolated_no_nic", RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256}
	write(fleetDir, entry.OperationID+".json", entry)
	sourceEntry := entry
	sourceEntry.OperationID = r.Manifest.Source.StartOperationID
	sourceEntry.CommandSHA256 = r.Manifest.Source.StartCommandSHA256
	write(fleetDir, sourceEntry.OperationID+".json", sourceEntry)
	originalEntry := entry
	originalEntry.OperationID = original.OperationID
	originalEntry.CommandSHA256 = original.CommandSHA256
	write(fleetDir, originalEntry.OperationID+".json", originalEntry)
	f := &PersistentFleet{ctx: context.Background(), p: m.p, dir: fleetDir, managers: map[string]*PersistentManager{original.OperationID: m}, limits: FleetLimits{UIDBase: m.p.UID, GIDBase: m.p.GID}}
	return f, cleanup
}
func TestOrdinaryCleanupAcceptedPredecessor(t *testing.T) {
	for _, collected := range []bool{false, true} {
		t.Run(map[bool]string{false: "retained", true: "already_collected"}[collected], func(t *testing.T) {
			f, c := ordinaryCleanupPredecessorFixture(t, collected)
			m := f.managers[c.DiskOwnerOperationID]
			root, err := unix.Open(m.p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(root)
			_, graphErr := readCheckpointProjection(context.Background(), m.p)
			if graphErr != nil {
				t.Fatal("predecessor projection", graphErr)
			}
			if err = verifyOrdinaryDisposalHistory(m.p.Workspace, c.Disposal); err != nil {
				t.Fatal("predecessor disposal history", err)
			}
			chain, err := ordinaryCleanupAuthority(context.Background(), root, m, c)
			if err != nil {
				t.Fatal("predecessor chain", err)
			}
			if err = ordinaryCleanupAbsent(context.Background(), m.p, c, chain); err != nil {
				t.Fatal("predecessor absence", err)
			}
			if _, _, err = buildOrdinaryCleanupPlan(context.Background(), root, m.p, c, chain); err != nil {
				t.Fatal("predecessor plan", err)
			}
			e := prepareOrdinaryCleanupDisk(t, f, c)
			r, err := f.ExecuteOrdinaryResumeCleanup(context.Background(), e)
			if err != nil || !e.AcceptsResult(r) {
				t.Fatal("cleanup predecessor", err)
			}
			if r.Removed.CheckpointCount != 2 || r.Removed.SourceCopyCount != 1 || r.Removed.SourceCopyBytes != c.Disposal.Command.Recovery.Command.Prepared.RootSize+c.Disposal.Command.Recovery.Command.Prepared.DataSize {
				t.Fatal("wrong independent totals")
			}
			f = reopenOrdinaryCleanupFixture(t, f, c)
			if _, found, err := f.LookupOrdinaryResumeCleanup(context.Background(), c); err != nil || !found {
				t.Fatal("fresh predecessor lookup", found, err)
			}
		})
	}
}
