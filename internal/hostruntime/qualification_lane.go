package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// QualificationReserve is an explicit administrator allocation outside tenant
// limits. CPU is an entitlement within the host's existing outer cgroup caps.
type QualificationReserve struct {
	VCPUs     int64 `json:"vcpus"`
	MemoryMiB int64 `json:"memory_mib"`
	DiskMiB   int64 `json:"disk_mib"`
}

func (r QualificationReserve) Valid() bool {
	return r.VCPUs >= 1 && r.VCPUs <= 16 && r.MemoryMiB >= 256 && r.MemoryMiB <= 131072 && r.DiskMiB >= 2 && r.DiskMiB <= 2097152
}

type qualificationLane struct {
	profile   Profile
	reserve   QualificationReserve
	blocked   bool
	blockedAt string // fixed diagnostic labels only, guarded by f.mu
	done      chan struct{}
	capacity  func(string, int64, int64) error
	residue   func(context.Context, Profile) error
	// retention counts the retention prunes' outcomes (guarded by f.mu).
	retention qualificationRetentionState
	// probeRetryReport receives the smoke's allow-probe retry decisions
	// (guarded by f.mu); nil drops them.
	probeRetryReport func(AllowProbeRetryEvent)
}

func laneJournalClean(ctx context.Context, p Profile) error {
	runs := filepath.Join(p.Workspace, "runs")
	if st, e := os.Lstat(runs); e == nil {
		if !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
			return ErrRecoveryRequired
		}
		entries, e := os.ReadDir(runs)
		if e != nil || len(entries) != 0 {
			return ErrRecoveryRequired
		}
	} else if !os.IsNotExist(e) {
		return ErrRecoveryRequired
	}
	// SEC-90: the journal is read below the workspace pinned once
	// (operations_journal.go).
	dir, e := openOperationsJournalIn(p.Workspace)
	if os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return ErrRecoveryRequired
	}
	defer dir.Close()
	_, e = scanJournalAt(ctx, dir, false, true, journalScopeOf(p))
	return e
}
func qualificationLaneProfile(p Profile) Profile {
	lane := p
	lane.Workspace = filepath.Join(p.Workspace, "qualification")
	lane.PersistentNetworkMode = "restricted_ipv4_egress"
	lane.networkWorkspace = p.Workspace
	lane.qualificationNetwork = true
	return lane
}

// QualificationLaneSHA256 returns the profile digest used by the smoke lane
// for this fleet profile. It performs no host checks and grants no readiness.
func (p Profile) QualificationLaneSHA256() string {
	return profileHash(qualificationLaneProfile(p))
}

func laneWorkspace(p Profile) (Profile, error) {
	lane := qualificationLaneProfile(p)
	if e := os.Mkdir(lane.Workspace, 0700); e != nil && !os.IsExist(e) {
		return lane, e
	}
	if e := trusted(lane.Workspace, true); e != nil {
		return lane, e
	}
	st, e := os.Lstat(lane.Workspace)
	if e != nil || st.Mode().Perm() != 0700 {
		return lane, ErrRecoveryRequired
	}
	if e = syncDir(p.Workspace); e != nil {
		return lane, e
	}
	return lane, nil
}

// EnableQualificationLane must run during helper setup before serving requests.
// It keeps the original workspace exclusion lease for this fleet owner's life.
// Generation, smoke, lookup and fencing must all use the returned real profile.
func (f *PersistentFleet) EnableQualificationLane(reserve QualificationReserve) (Profile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var empty Profile
	if f.closed || f.qualification != nil || !qualificationConfigurationFits(f.p, f.limits, reserve, int64(runtime.NumCPU())) {
		return empty, ErrInvalid
	}
	if e := f.acquireRuntime(); e != nil {
		return empty, e
	}
	// Switching journals must not hide an incomplete legacy smoke.
	if e := laneJournalClean(f.ctx, f.p); e != nil {
		return empty, e
	}
	p, e := laneWorkspace(f.p)
	if e != nil {
		return empty, e
	}
	if e = qualificationArtifactsFit(p, reserve.DiskMiB); e != nil {
		return empty, e
	}
	lane := &qualificationLane{profile: p, reserve: reserve}
	f.qualification = lane
	// Uncertain lane history blocks starts/qualification, but startup deliberately
	// succeeds so the owner can still inspect/stop/delete existing tenant guests.
	check, err := lane.clean(f.ctx)
	lane.recordCheck("startup", check, err)
	return p, nil
}
func qualificationArtifactsFit(p Profile, diskMiB int64) error {
	total := int64((160 + qualificationProvenanceBudgetMiB) << 20) // bounded journal, probe metadata, and immutable provenance sidecars.
	for _, a := range append(profileArtifacts(p), p.Firecracker) {
		st, e := os.Stat(a.Path)
		if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > artifactLimit(p, a) {
			return ErrRecoveryRequired
		}
		total += st.Size()
	}
	if total > diskMiB<<20 {
		return ErrBusy
	}
	return nil
}
func (f *PersistentFleet) qualificationCapacity(active, retained int64) error {
	return f.qualificationResourceCapacity(active*768, retained*768)
}
func (f *PersistentFleet) qualificationResourceCapacity(memoryMiB, diskMiB int64) error {
	tenantMiB, qualificationMiB := memoryMiB, int64(0)
	if f.qualification != nil {
		if f.qualification.blocked {
			return ErrRecoveryRequired
		}
		if f.qualification.done == nil {
			ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
			check, e := f.qualification.clean(ctx)
			cancel()
			if e != nil {
				f.qualification.recordCheck("admission", check, e)
				return e
			}
		}
		qualificationMiB = f.qualification.reserve.MemoryMiB
		memoryMiB += qualificationMiB
		diskMiB += f.qualification.reserve.DiskMiB
	}
	// Qualification runtimes live in the smoke parent, not under persistent.
	if e := f.ancestorCapacity(tenantMiB, qualificationMiB); e != nil {
		return e
	}
	check := fleetHostResourceCapacity
	if f.qualification != nil && f.qualification.capacity != nil {
		check = func(workspace string, memoryMiB, diskMiB int64) error {
			return f.qualification.capacity(workspace, (memoryMiB+767)/768, (diskMiB+767)/768)
		}
	}
	return check(f.p.Workspace, memoryMiB, diskMiB)
}
func (f *PersistentFleet) RunQualification(ctx context.Context, id string, policy PolicyObserver) (Receipt, error) {
	if !resourceQualificationAllowed(ctx) {
		return Receipt{}, ErrInvalid
	}
	return f.runQualification(ctx, id, policy, func(ctx context.Context, p Profile, id string, policy PolicyObserver) (Receipt, error) {
		// Legacy profiles without a complete resource envelope cannot create
		// historical transition provenance. Their normal smoke behavior stays intact.
		if _, ok := ctx.Value(resourceEnvelopeKey{}).(resourceEnvelopeConfig); !ok || f.p.RuntimeProfile == nil || p.RuntimeProfile == nil {
			return RunWithPolicy(ctx, p, id, policy)
		}
		observe := func(ctx context.Context, profile Profile) (HostGeneration, checkpoint.Compatibility, error) {
			g, e := policyGeneration(policy)(ctx, profile)
			if e != nil {
				return g, checkpoint.Compatibility{}, e
			}
			compatibility, e := CurrentCheckpointCompatibility(ctx, profile)
			return g, compatibility, e
		}
		return captureQualification(ctx, f.p, p, id, observe, func(ctx context.Context) (Receipt, error) { return RunWithPolicy(ctx, p, id, policy) })
	})
}
func (f *PersistentFleet) runQualification(ctx context.Context, id string, policy PolicyObserver, execute func(context.Context, Profile, string, PolicyObserver) (Receipt, error)) (Receipt, error) {
	f.mu.Lock()
	var empty Receipt
	lane := f.qualification
	if f.closed || lane == nil || !operationPattern.MatchString(id) || policy == nil {
		f.mu.Unlock()
		return empty, ErrInvalid
	}
	if lane.done != nil {
		f.mu.Unlock()
		return empty, ErrBusy
	}
	if lane.blocked {
		f.mu.Unlock()
		return empty, ErrRecoveryRequired
	}
	if old, e := f.legacyQualification(id); e != nil {
		f.mu.Unlock()
		return empty, e
	} else if old != nil {
		f.mu.Unlock()
		return empty, ErrGenerationConflict
	}
	entries, e := f.entries()
	if e != nil {
		f.mu.Unlock()
		return empty, e
	}
	_, _, resources, e := f.resourceUsage(entries)
	if e == nil {
		e = f.qualificationResourceCapacity(resources.MemoryMiB, resources.DiskMiB)
	}
	if e != nil {
		f.mu.Unlock()
		return empty, e
	}
	// Retention runs before this run's capture can meet the record cap. A
	// failed or deferred prune never blocks a renewal: every file stays and
	// the cap remains the backstop. Its cause is reported if the run fails.
	// The journal and pool history prune runs only after a successful
	// capture prune: an operation is kept while its capture is on disk.
	// Every prune that does not complete is counted and reported
	// (qualification_retention_report.go), so retention cannot stop
	// silently.
	pruneErr := f.pruneQualificationProvenanceLocked(ctx, entries, id)
	events := []*QualificationRetentionEvent{lane.retention.record(retentionProvenance, pruneErr, false)}
	if pruneErr == nil {
		pruneErr = f.pruneQualificationHistoryLocked(ctx, id)
		events = append(events, lane.retention.record(retentionHistory, pruneErr, false))
	} else {
		events = append(events, lane.retention.record(retentionHistory, nil, true))
	}
	// The tenant network prune (tenant_network_retention_linux.go) runs after
	// the history prune released the lane and pool locks. It reads no
	// qualification record, so it runs whatever the other prunes did.
	pool, tenantErr := f.pruneTenantNetworkHistoryLocked(ctx)
	events = append(events, lane.retention.record(retentionTenantNetwork, tenantErr, false), lane.retention.observePool(pool.Occupancy))
	if pruneErr == nil {
		pruneErr = tenantErr
	}
	report := lane.retention.report
	probeRetryReport := lane.probeRetryReport
	lane.done = make(chan struct{})
	done := lane.done
	p := lane.profile
	f.mu.Unlock()
	for _, event := range events {
		if event != nil {
			report(*event)
		}
	}
	runCtx, cancel := context.WithCancel(withAllowProbeRetryReport(ctx, probeRetryReport))
	stop := context.AfterFunc(f.ctx, cancel)
	var receipt Receipt
	_, runErr := lane.clean(runCtx)
	if runErr == nil {
		receipt, runErr = execute(runCtx, p, id, policy)
	}
	stop()
	cancel()
	journalErr := f.finishQualification(p, lane, done)
	if runErr != nil && pruneErr != nil {
		runErr = errors.Join(runErr, pruneErr)
	}
	return receipt, errors.Join(runErr, journalErr)
}

// legacyQualification is called only while f.mu and its original workspace
// exclusion lease are held. Completed legacy receipts remain recoverable, never
// valid for the new lane generation; unfinished legacy history is never hidden.
func (f *PersistentFleet) legacyQualification(id string) (*Receipt, error) {
	// SEC-90: the journal is read below the workspace pinned once
	// (operations_journal.go).
	dir, e := openOperationsJournalIn(f.p.Workspace)
	if os.IsNotExist(e) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	defer dir.Close()
	journal, e := scanJournalAt(f.ctx, dir, false, true, smokeJournal)
	if e != nil {
		return nil, e
	}
	if _, ok := journal.Fences[id]; ok {
		return nil, ErrFenced
	}
	if receipt, ok := journal.Receipts[id]; ok {
		return &receipt, nil
	}
	return nil, nil
}
func (f *PersistentFleet) LookupQualification(ctx context.Context, id string) (Receipt, error) {
	f.mu.Lock()
	if f.closed || f.qualification == nil {
		f.mu.Unlock()
		return Receipt{}, ErrInvalid
	}
	p := f.qualification.profile
	old, e := f.legacyQualification(id)
	f.mu.Unlock()
	if e != nil {
		return Receipt{}, e
	}
	if old != nil {
		return *old, nil
	}
	return Lookup(ctx, p, id)
}
func (f *PersistentFleet) FenceQualification(ctx context.Context, id string) (FenceReceipt, error) {
	return f.fenceQualification(ctx, id, func(ctx context.Context, p Profile, id string) (FenceReceipt, error) {
		if e := validateInspectionProfile(p); e != nil {
			return FenceReceipt{}, e
		}
		return fence(ctx, p, id, func(profile Profile) error { return qualificationFenceResidue(ctx, profile, id) })
	})
}
func (f *PersistentFleet) fenceQualification(ctx context.Context, id string, execute func(context.Context, Profile, string) (FenceReceipt, error)) (FenceReceipt, error) {
	f.mu.Lock()
	if f.closed || f.qualification == nil || !operationPattern.MatchString(id) {
		f.mu.Unlock()
		return FenceReceipt{}, ErrInvalid
	}
	lane := f.qualification
	if lane.done != nil {
		f.mu.Unlock()
		return FenceReceipt{}, ErrBusy
	}
	old, e := f.legacyQualification(id)
	p := lane.profile
	if e != nil {
		f.mu.Unlock()
		return FenceReceipt{}, e
	}
	if old != nil {
		f.mu.Unlock()
		return FenceReceipt{}, ErrOperationConflict
	}
	lane.done = make(chan struct{})
	done := lane.done
	f.mu.Unlock()
	runCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(f.ctx, cancel)
	receipt, runErr := execute(runCtx, p, id)
	stop()
	cancel()
	journalErr := f.finishQualification(p, lane, done)
	return receipt, errors.Join(runErr, journalErr)
}
func (f *PersistentFleet) finishQualification(p Profile, lane *qualificationLane, done chan struct{}) error {
	cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
	check, journalErr := lane.clean(cleanCtx)
	cleanCancel()
	f.mu.Lock()
	lane.recordCheck("finish", check, journalErr)
	lane.done = nil
	close(done)
	f.mu.Unlock()
	return journalErr
}

// Only the checks that already fence admission call recordCheck. Never retain
// the underlying error for shutdown logging: it can include paths or IDs.
func (l *qualificationLane) recordCheck(phase, check string, err error) {
	l.blocked = err != nil
	l.blockedAt = ""
	if err == nil {
		return
	}
	class := "error"
	switch {
	case errors.Is(err, ErrRecoveryRequired):
		class = "recovery"
	case errors.Is(err, context.DeadlineExceeded):
		class = "deadline"
	case errors.Is(err, context.Canceled):
		class = "canceled"
	}
	l.blockedAt = phase + " " + check + " " + class
}

func (l *qualificationLane) clean(ctx context.Context) (string, error) {
	if e := laneJournalClean(ctx, l.profile); e != nil {
		return "journal", e
	}
	check := qualificationIdleResidue
	if l.residue != nil {
		check = l.residue
	}
	return "residue", check(ctx, l.profile)
}

func qualificationConfigurationFits(p Profile, limits FleetLimits, reserve QualificationReserve, cpus int64) bool {
	return p.ValidateQualificationReserve(limits, reserve, cpus) == nil
}

// ValidateQualificationReserve checks a loaded profile against the fleet and
// visible CPU count. The helper repeats this check before opening the lane and
// separately checks the workspace, journal and artifact staging budget.
func (p Profile) ValidateQualificationReserve(limits FleetLimits, reserve QualificationReserve, cpus int64) error {
	matchesProfile := reserve.VCPUs == p.RuntimeShape().VCPUs &&
		reserve.MemoryMiB == p.RuntimeShape().MemoryBudgetMiB() &&
		reserve.DiskMiB == p.RuntimeShape().DiskBudgetMiB()
	if !matchesProfile {
		shape := p.RuntimeShape()
		return fmt.Errorf("qualification reserve must match smoke profile (vcpus=%d, memory_mib=%d, disk_mib=%d)", shape.VCPUs, shape.MemoryBudgetMiB(), shape.DiskBudgetMiB())
	}
	if !reserve.Valid() || !limits.Valid() {
		return errors.New("invalid qualification reserve or fleet capacity")
	}
	if !p.RestrictedNetwork {
		return errors.New("qualification requires restricted network")
	}
	if limits.VCPUs+reserve.VCPUs > cpus {
		return errors.New("fleet and qualification vCPUs exceed available CPUs")
	}
	if (p.UID >= limits.UIDBase && p.UID < limits.UIDBase+1024) || (p.GID >= limits.GIDBase && p.GID < limits.GIDBase+1024) {
		return errors.New("qualification identity overlaps fleet range")
	}
	return nil
}
