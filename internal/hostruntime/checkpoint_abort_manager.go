package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// checkpointPreclaimProof is deliberately stronger than absence of a receipt:
// the complete protected graph must still own an intact, unclaimed checkpoint.
func checkpointPreclaimProof(ctx context.Context, p Profile, c ResumeCommand, g checkpointProjection, integrity *checkpoint.DiskRecoveryEvidence) (SuspendResult, error) {
	var zero SuspendResult
	if !c.Valid() || c.ProfileSHA256 != profileHash(p) {
		return zero, ErrRecoveryRequired
	}
	if g.active {
		if len(g.aborts) != 1 || g.aborts[c.Identity.OperationID].SHA256() == "" || len(g.suspends) != len(g.suspended) || len(g.resumes) != len(g.resumed) {
			return zero, ErrRecoveryRequired
		}
		for _, o := range g.owners {
			if o.Resume != nil && o.ResumeExit == nil {
				return zero, ErrRecoveryRequired
			}
		}
	}
	s, ok := g.suspended[c.Manifest.Source.SuspendOperationID]
	if !ok || s.Manifest.SHA256() != c.ManifestSHA256 || g.checkpointDamageFenced(c.Manifest.Source.SuspendOperationID) {
		return zero, ErrRecoveryRequired
	}
	binding := CheckpointCleanupCommand{Version: 1, OperationID: c.Identity.OperationID, MachineID: c.Manifest.Source.MachineID, NodeID: c.Manifest.Source.NodeID, NodeGenerationSHA256: c.Identity.NodeGenerationSHA256, StartOperationID: c.Manifest.Source.StartOperationID, StartCommandSHA256: c.Manifest.Source.StartCommandSHA256, DiskOwnerOperationID: c.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: profileHash(p)}
	for _, old := range g.suspended {
		binding.Checkpoints = append(binding.Checkpoints, CheckpointPin{CheckpointID: old.Manifest.CheckpointID, ManifestSHA256: old.Manifest.SHA256()})
	}
	sort.Slice(binding.Checkpoints, func(i, j int) bool { return binding.Checkpoints[i].CheckpointID < binding.Checkpoints[j].CheckpointID })
	// The abort itself is checked below; use the physical source graph here.
	base := g
	base.aborts = nil
	base.aborted = nil
	if !checkpointCleanupAuthorityMatches(binding, profileHash(p), base) {
		return zero, ErrRecoveryRequired
	}
	owner := g.owners[c.Manifest.Source.SuspendOperationID]
	if owner.Phase != "source_exited" || owner.Revision != 1 || owner.Resume != nil || owner.Runtime != nil || owner.ResumeExit != nil || owner.SourceExit == nil || *owner.SourceExit != s.SourceExit {
		return zero, ErrRecoveryRequired
	}
	id := c.Identity.OperationID
	if _, ok := g.resumes[id]; ok {
		return zero, ErrRecoveryRequired
	}
	if err := checkpointUnlaunchedAbsent(p.Workspace, id); err != nil {
		return zero, err
	}
	if _, err := os.Lstat(filepath.Join(p.Workspace, "checkpoint-deletions")); !os.IsNotExist(err) {
		return zero, ErrRecoveryRequired
	}
	store, err := checkpoint.OpenReader(filepath.Join(p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return zero, err
	}
	defer store.Close()
	if integrity == nil {
		_, err = store.Verify(ctx, c.Manifest.CheckpointID, c.ManifestSHA256)
	} else {
		var verified checkpoint.Ownership
		verified, err = store.OwnershipDiskRecovery(ctx, c.Manifest.CheckpointID, c.ManifestSHA256, *integrity)
		if err == nil && (verified.Phase != "source_exited" || verified.Revision != 1 || verified.Resume != nil || verified.SourceExit == nil || *verified.SourceExit != s.SourceExit) {
			err = ErrRecoveryRequired
		}
	}
	if err != nil {
		return zero, err
	}
	return s, ctx.Err()
}

func (m *PersistentManager) checkpointAbortLock(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if m.closed || (m.session != nil && m.active.State != "suspended") {
		return ErrRecoveryRequired
	}
	if m.lock == nil {
		l, e := persistentProfileLock(m.p)
		if e != nil {
			return e
		}
		m.lock = l
	}
	return nil
}

func (m *PersistentManager) ProbeCheckpointResumeRefusal(ctx context.Context, q CheckpointResumeRefusalProbe) (CheckpointResumeRefusalResult, error) {
	return m.probeCheckpointResumeRefusal(ctx, q, CurrentCheckpointCompatibility)
}
func (m *PersistentManager) probeCheckpointResumeRefusal(ctx context.Context, q CheckpointResumeRefusalProbe, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (CheckpointResumeRefusalResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z CheckpointResumeRefusalResult
	if !q.ValidAt(time.Now().UTC()) {
		return z, ErrInvalid
	}
	if err := m.checkpointAbortLock(ctx); err != nil {
		return z, err
	}
	g, err := readCheckpointProjection(ctx, m.p)
	if err != nil {
		return z, err
	}
	if len(g.aborts) != 0 {
		return z, ErrRecoveryRequired
	}
	if m.session != nil && m.active.OperationID != q.Resume.Manifest.Source.StartOperationID {
		return z, ErrRecoveryRequired
	}
	// Inspection cannot authorize a claim. If strict disk recovery inspection
	// fails, the ordinary full verification below must still succeed.
	var integrity *checkpoint.DiskRecoveryEvidence
	store, inspectErr := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if inspectErr != nil {
		return z, inspectErr
	}
	_, evidence, inspectErr := store.InspectDiskRecovery(ctx, q.Resume.Manifest.CheckpointID, q.Resume.ManifestSHA256)
	store.Close()
	if inspectErr == nil {
		integrity = &evidence
	}
	s, err := checkpointPreclaimProof(ctx, m.p, q.Resume, g, integrity)
	if err != nil {
		return z, err
	}
	current, err := observe(ctx, m.p)
	if err != nil {
		return z, err
	}
	z = CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: current, SourceExit: s.SourceExit, OwnershipRevision: 1, ObservedAt: time.Now().UTC(), Classification: "incompatible_preclaim", Integrity: integrity}
	if integrity != nil {
		z.Classification = CheckpointIntegrityRefusalClassification
	}
	if ctx.Err() != nil || !z.ValidFor(q) || !q.ValidAt(time.Now().UTC()) {
		return CheckpointResumeRefusalResult{}, ErrRecoveryRequired
	}
	return z, nil
}

func (m *PersistentManager) LookupCheckpointAbort(ctx context.Context, c CheckpointAbortCommand) (CheckpointAbortResult, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z CheckpointAbortResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	g, err := readCheckpointProjection(ctx, m.p)
	if err != nil {
		return z, false, err
	}
	old, ok := g.aborted[c.Resume.Identity.OperationID]
	if !ok {
		return z, false, nil
	}
	if !old.ValidFor(c) {
		return z, false, ErrProfileConflict
	}
	return old, true, nil
}
func (m *PersistentManager) AbortCheckpoint(ctx context.Context, c CheckpointAbortCommand) (CheckpointAbortResult, error) {
	return m.abortCheckpoint(ctx, c, CurrentCheckpointCompatibility)
}

// AbortCheckpointReceipt is AbortCheckpoint with its replay marker (CKP-100).
func (m *PersistentManager) AbortCheckpointReceipt(ctx context.Context, c CheckpointAbortCommand) (ExecutedReceipt[CheckpointAbortResult], error) {
	return m.abortCheckpointReceipt(ctx, c, CurrentCheckpointCompatibility, nil)
}
func (m *PersistentManager) abortCheckpoint(ctx context.Context, c CheckpointAbortCommand, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (CheckpointAbortResult, error) {
	out, err := m.abortCheckpointReceipt(ctx, c, observe, nil)
	return out.Result, err
}
func (m *PersistentManager) abortCheckpointReceipt(ctx context.Context, c CheckpointAbortCommand, observe func(context.Context, Profile) (checkpoint.Compatibility, error), hook func(string) error) (ExecutedReceipt[CheckpointAbortResult], error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z ExecutedReceipt[CheckpointAbortResult]
	if !c.Valid() {
		return z, ErrInvalid
	}
	if err := m.checkpointAbortLock(ctx); err != nil {
		return z, err
	}
	// SEC-90 slice 3: the projection is read below the journal the intent
	// and the receipt are then written below.
	j, err := openCheckpointJournal(m.p.Workspace)
	if err != nil {
		return z, err
	}
	defer j.Close()
	g, err := readCheckpointProjectionIn(ctx, j, m.p)
	if err != nil {
		return z, err
	}
	if old, ok := g.aborted[c.Resume.Identity.OperationID]; ok {
		if !old.ValidFor(c) {
			return z, ErrProfileConflict
		}
		// CKP-100: this call ran nothing; the receipt is this helper's own
		// durable abort for the same command.
		return replayedReceipt(old), nil
	}
	if old, ok := g.aborts[c.Resume.Identity.OperationID]; ok && old.SHA256() != c.SHA256() {
		return z, ErrProfileConflict
	}
	if m.session != nil && m.active.OperationID != c.Resume.Manifest.Source.StartOperationID {
		return z, ErrRecoveryRequired
	}
	s, err := checkpointPreclaimProof(ctx, m.p, c.Resume, g, c.Refusal.Integrity)
	if err != nil {
		return z, err
	}
	if s.SourceExit != c.Refusal.SourceExit || g.owners[c.Resume.Manifest.Source.SuspendOperationID].Revision != c.Refusal.OwnershipRevision {
		return z, ErrRecoveryRequired
	}
	current, err := observe(ctx, m.p)
	if err != nil {
		return z, err
	}
	expected := c.Resume.Manifest.Compatibility
	if current.HostBootID != expected.HostBootID || current.HostID != expected.HostID || current.Architecture != expected.Architecture {
		return z, ErrRecoveryRequired
	}
	if err = ctx.Err(); err != nil {
		return z, err
	}
	if _, ok := g.aborts[c.Resume.Identity.OperationID]; !ok {
		if err = j.write(c.Resume.Identity.OperationID+".abort-intent.json", c); err != nil {
			return z, err
		}
	}
	if err = receiptHook(hook, "before_completion_time"); err != nil {
		return z, err
	}
	// CKP-18: the deadline is decided once, against the completion stamp,
	// before the durable receipt. No deadline or cancellation may turn the
	// published receipt into a reported failure.
	completed, err := receiptCompletionTime(ctx, time.Time{})
	if err != nil {
		return z, err
	}
	r := CheckpointAbortResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), SourceExit: s.SourceExit, OwnershipRevision: 1, CompletedAt: completed}
	if !r.ValidFor(c) {
		return z, ErrRecoveryRequired
	}
	if err = receiptHook(hook, "completion_stamped"); err != nil {
		return z, err
	}
	if err = j.write(c.Resume.Identity.OperationID+".aborted.json", r); err != nil {
		return z, err
	}
	if err = receiptHook(hook, "receipt_published"); err != nil {
		return z, err
	}
	return freshReceipt(r), nil
}

func (f *PersistentFleet) checkpointPrelaunchManager(ctx context.Context, c ResumeCommand) (*PersistentManager, func(), context.Context, error) {
	return f.checkpointPrelaunchManagerWith(ctx, c, readCheckpointProjection)
}

// checkpointDamageProbeManager is the damage probe's admission (CKP-117): the
// prelaunch admission with the same route binding, borrowed manager, busy set
// and other-alias exclusion, whose projection tolerates exactly the probed
// capture's unreadable publication metadata (readCheckpointDamageProjection).
// Only ProbeCheckpointDamage uses it; it admits a diagnosis, nothing else.
func (f *PersistentFleet) checkpointDamageProbeManager(ctx context.Context, c ResumeCommand) (*PersistentManager, func(), context.Context, error) {
	return f.checkpointPrelaunchManagerWith(ctx, c, func(ctx context.Context, p Profile) (checkpointProjection, error) {
		return readCheckpointDamageProjection(ctx, p, c)
	})
}

func (f *PersistentFleet) checkpointPrelaunchManagerWith(ctx context.Context, c ResumeCommand, project func(context.Context, Profile) (checkpointProjection, error)) (*PersistentManager, func(), context.Context, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	entries, err := f.entries()
	if err != nil {
		return nil, nil, nil, err
	}
	source, ok := entries[c.Manifest.Source.StartOperationID]
	if !ok || source.CommandSHA256 != c.Manifest.Source.StartCommandSHA256 || source.Owner != c.Manifest.Source.DiskOwnerOperationID {
		return nil, nil, nil, ErrProfileConflict
	}
	want := source
	want.OperationID = c.Identity.OperationID
	want.CommandSHA256 = c.SHA256()
	want.RestoreManifestSHA256 = ""
	if alias, exists := entries[c.Identity.OperationID]; exists {
		if !sameFleetEntry(alias, want) {
			return nil, nil, nil, ErrProfileConflict
		}
	} else if _, err := f.retiredRouteReplay(entries, source.Owner, want); err != nil {
		// R5 (docs/fleet-route-retention.md §3.3): a retired alias binds
		// like a live one.
		return nil, nil, nil, err
	}
	m := f.borrowCheckpointSourceLocked(source)
	if f.checkpointActivities[source.Owner] != nil {
		return nil, nil, nil, ErrBusy
	}
	graph, err := project(ctx, m.p)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, alias := range entries {
		if alias.Owner == source.Owner && alias.OperationID != c.Identity.OperationID && checkpointRoutePending(alias, graph) {
			return nil, nil, nil, ErrRecoveryRequired
		}
	}
	call, done, err := f.beginRecoveryObservationLocked(ctx, source.Owner)
	if err != nil {
		return nil, nil, nil, err
	}
	return m, done, call, nil
}
func (f *PersistentFleet) ProbeCheckpointResumeRefusal(ctx context.Context, q CheckpointResumeRefusalProbe) (CheckpointResumeRefusalResult, error) {
	var z CheckpointResumeRefusalResult
	if !q.ValidAt(time.Now().UTC()) {
		return z, ErrInvalid
	}
	m, done, call, err := f.checkpointPrelaunchManager(ctx, q.Resume)
	if err != nil {
		return z, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	return m.ProbeCheckpointResumeRefusal(call, q)
}
func (f *PersistentFleet) AbortCheckpoint(ctx context.Context, c CheckpointAbortCommand) (CheckpointAbortResult, error) {
	out, err := f.abortCheckpointReceipt(ctx, c, nil)
	return out.Result, err
}

// AbortCheckpointReceipt is AbortCheckpoint with its replay marker (CKP-100).
func (f *PersistentFleet) AbortCheckpointReceipt(ctx context.Context, c CheckpointAbortCommand) (ExecutedReceipt[CheckpointAbortResult], error) {
	return f.abortCheckpointReceipt(ctx, c, nil)
}
func (f *PersistentFleet) abortCheckpointReceipt(ctx context.Context, c CheckpointAbortCommand, hook func(string) error) (ExecutedReceipt[CheckpointAbortResult], error) {
	var z ExecutedReceipt[CheckpointAbortResult]
	if !c.Valid() {
		return z, ErrInvalid
	}
	m, done, call, err := f.checkpointPrelaunchManager(ctx, c.Resume)
	if err != nil {
		return z, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	return m.abortCheckpointReceipt(call, c, CurrentCheckpointCompatibility, hook)
}
func (f *PersistentFleet) LookupCheckpointAbort(ctx context.Context, c CheckpointAbortCommand) (CheckpointAbortResult, bool, error) {
	var z CheckpointAbortResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	m, done, call, err := f.checkpointPrelaunchManager(ctx, c.Resume)
	if err != nil {
		return z, false, err
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	return m.LookupCheckpointAbort(call, c)
}
func (m *PersistentManager) releasePrelaunchBorrowedLock(f *PersistentFleet) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, cached := range f.managers {
		if cached == m {
			return
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock != nil {
		m.lock.Close()
		m.lock = nil
	}
}

// Called under the workspace lock immediately before the only resume claim.
// The journal is checked, listed and read below the descriptor j holds
// (SEC-90 slice 3); an absent journal fences nothing.
func checkpointResumeFenceIn(j *checkpointJournal, id string) error {
	if !j.exists() {
		return nil
	}
	return checkpointResumeFenceAt(j.dir, id)
}

// checkpointResumeFenceAt is the fence below the journal descriptor dir.
func checkpointResumeFenceAt(dir *os.File, id string) error {
	if _, err := lstatJournalAt(dir, id+".ordinary-execution-intent.json"); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	entries, err := listJournalAt(dir, 2049)
	if err != nil {
		return ErrRecoveryRequired
	}
	if len(entries) > 2048 {
		return ErrRecoveryRequired
	}
	sort.Strings(entries)
	read := false
	for _, name := range entries {
		if strings.HasSuffix(name, ".ordinary-repair-intent.json") {
			read = true
			raw, e := readJournalAt(dir, name, true)
			var intent OrdinaryResumeRecoveryRepairExecution
			if e != nil || decode(raw, &intent) != nil || !intent.Valid() || name != intent.Repair.RepairID+".ordinary-repair-intent.json" {
				return ErrRecoveryRequired
			}
			if intent.Repair.Command.Resume.Identity.OperationID == id {
				return ErrRecoveryRequired
			}
		}
	}
	// One directory barrier for every record read above (see scanJournal).
	if read {
		if e := syncJournalDir(dir); e != nil {
			return e
		}
	}

	if _, err := lstatJournalAt(dir, id+".ordinary-terminal-intent.json"); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	if _, err := lstatJournalAt(dir, id+".resume-retirement-intent.json"); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	if _, err := lstatJournalAt(dir, id+".abort-intent.json"); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	if _, err := lstatJournalAt(dir, id+damageClaimSuffix); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	// CKP-10 S2: a damage fence fences this exact operation permanently.
	if _, err := lstatJournalAt(dir, id+checkpointDamageFenceSuffix); !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	return nil
}

// Validate parent directories before trusting absence beneath them. A symlink,
// partial launch record or restored backing is never a no-launch proof.
func checkpointUnlaunchedAbsent(workspace, id string) error {
	for _, family := range []struct {
		dir      string
		suffixes []string
	}{
		{"persistent-ownership", []string{".prepared.json", ".launched.json", createKernelIntentSuffix}},
		{"persistent", []string{".intent.json", ".started.json", ".stop-intent.json", ".stopped.json"}},
		{"persistent-shutdown", []string{".intent.json", ".request.json", ".complete.json", ".fallback.json"}},
		{"persistent-disks", []string{""}},
	} {
		parent := filepath.Join(workspace, family.dir)
		if _, e := os.Lstat(parent); os.IsNotExist(e) {
			continue
		} else if e != nil {
			return e
		}
		if e := trusted(parent, true); e != nil {
			return e
		}
		for _, suffix := range family.suffixes {
			if _, e := os.Lstat(filepath.Join(parent, id+suffix)); !os.IsNotExist(e) {
				return ErrRecoveryRequired
			}
		}
	}
	return persistentDeleteResourcesAbsent(id)
}

// borrowCheckpointSourceLocked never opens or sweeps the owner's store.
func (f *PersistentFleet) borrowCheckpointSourceLocked(source fleetEntry) *PersistentManager {
	m := f.managers[source.Owner]
	if m == nil {
		p := f.p
		p.RuntimeProfile = cloneRuntimeProfile(source.RuntimeProfile)
		p.RuntimeProfileSHA256 = source.RuntimeProfileSHA256
		p.Workspace = filepath.Join(f.dir, source.Owner)
		p.UID = source.RuntimeUID
		p.GID = source.RuntimeGID
		p.PersistentNetworkMode = source.NetworkMode
		p.networkWorkspace = f.p.Workspace
		m = &PersistentManager{ctx: f.ctx, p: p}
	}
	return m
}
