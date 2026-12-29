package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// FleetLimits are trusted administrator budgets, including overhead/headroom.
// Reservations use each owner's immutable runtime shape; nil retains legacy budgets.
type FleetLimits struct {
	UIDBase   uint32 `json:"uid_base"`
	GIDBase   uint32 `json:"gid_base"`
	VCPUs     int64  `json:"vcpus"`
	MemoryMiB int64  `json:"memory_mib"`
	DiskMiB   int64  `json:"disk_mib"`
}

func (l FleetLimits) Valid() bool {
	return l.UIDBase >= 65536 && l.GIDBase >= 65536 && l.UIDBase <= 1<<30 && l.GIDBase <= 1<<30 && l.VCPUs > 0 && l.VCPUs <= 16 && l.MemoryMiB >= 768 && l.MemoryMiB <= 1<<20 && l.DiskMiB >= 768 && l.DiskMiB <= 1<<30
}

type fleetEntry struct {
	RestoreManifestSHA256 string                `json:"restore_manifest_sha256,omitempty"`
	RuntimeProfile        *runtimeprofile.Shape `json:"runtime_profile,omitempty"`
	RuntimeProfileSHA256  string                `json:"runtime_profile_sha256,omitempty"`
	RuntimeUID            uint32                `json:"runtime_uid"`
	RuntimeGID            uint32                `json:"runtime_gid"`
	Version               int                   `json:"version"`
	Owner                 string                `json:"owner"`
	OperationID           string                `json:"operation_id"`
	CommandSHA256         string                `json:"command_sha256"`
	NetworkMode           string                `json:"network_mode"`
	ProfileSHA256         string                `json:"profile_sha256"`
}
type PersistentFleet struct {
	damageAttempts                        map[string]*damageAttempt
	ordinaryDisposalSessions              map[string]*ordinaryResumeDisposalSession
	ordinaryCleanupSessions               map[string]*ordinaryResumeCleanupSession
	transitionPredecessorDisposalSessions map[string]*checkpointTransitionPredecessorDisposalSession
	transitionResumeSessions              map[string]*checkpointTransitionResumeSession
	transitionAmbiguousDisposalSessions   map[string]*checkpointTransitionAmbiguousDisposalSession
	transitionDisposalSessions            map[string]*checkpointTransitionDisposalSession
	transitionAmbiguousSessions           map[string]*checkpointTransitionAmbiguousSession
	transitionNeverSessions               map[string]*checkpointTransitionNeverSession
	transitionTerminalSessions            map[string]*checkpointTransitionTerminalSession
	resumeDisposalSessions                map[string]*checkpointResumeDisposalSession
	ordinaryRecoveryPolicy                *OrdinaryResumeRecoveryPolicy
	ordinaryRecoverySessions              map[string]*ordinaryResumeRecoverySession

	resumeRetirementPolicy          *CheckpointResumeRetirementPolicy
	resumeRetirementSessions        map[string]*checkpointResumeRetirementSession
	checkpointActivities            map[string]*fleetCheckpointActivity
	qualification                   *qualificationLane
	mu                              sync.Mutex
	ctx                             context.Context
	cancel                          context.CancelFunc
	p                               Profile
	limits                          FleetLimits
	dir                             string
	lock, runtimeLock, identityLock *os.File
	managers                        map[string]*PersistentManager
	exportLease                     chan struct{}
	publicationImportLease          chan struct{}
	publicationImportOwner          string
	publicationImportCommand        string
	publicationImportCancel         context.CancelFunc
	routeRetention                  fleetRouteRetentionState
	closed                          bool
	// ancestorMemory reads the fleet's ancestor cgroup limits (INS-04). It
	// is set only for the explicit delegated cgroup root; nil skips the fence.
	ancestorMemory  func() (ancestorMemory, error)
	ancestorReserve ancestorReservation
}

func NewPersistentFleet(ctx context.Context, p Profile, limits FleetLimits) (*PersistentFleet, error) {
	return newPersistentFleet(ctx, p, limits, nil)
}

// NewDelegatedPersistentFleet holds the existing host-wide fleet lock
// continuously from before the first cgroup write until fleet shutdown.
// Recovery-only opens never prepare delegated cgroups.
func NewDelegatedPersistentFleet(ctx context.Context, p Profile, limits FleetLimits) (*PersistentFleet, error) {
	return newPersistentFleet(ctx, p, limits, PrepareDelegatedCgroups)
}

func newPersistentFleet(ctx context.Context, p Profile, limits FleetLimits, prepare func(context.Context, Profile, ...FleetLimits) error) (*PersistentFleet, error) {
	p = copyPreviewPolicy(p)
	if e := recoveryAdmissionFence(p); e != nil {
		return nil, e
	}
	if !validRuntimeProfile(p.RuntimeProfile, p.RuntimeProfileSHA256) || !limits.Valid() || limits.VCPUs > int64(runtime.NumCPU()) {
		return nil, ErrInvalid
	}
	var identity *os.File
	defer func() {
		if identity != nil {
			identity.Close()
		}
	}()
	if prepare != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var err error
		identity, err = fleetIdentityLock(limits)
		if err != nil {
			return nil, err
		}
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if err = recoveryAdmissionFence(p); err != nil {
			return nil, err
		}
		if !fleetIdentityIntact(identity, limits) {
			return nil, ErrRecoveryRequired
		}
		if err = prepare(ctx, p, limits); err != nil {
			return nil, fmt.Errorf("prepare delegated cgroups: %w", err)
		}
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if !fleetIdentityIntact(identity, limits) {
			return nil, ErrRecoveryRequired
		}
	}
	if e := validateProfileWith(ctx, p, profileWorkspace); e != nil {
		return nil, e
	}
	if e := fleetLegacyClear(p, nil); e != nil {
		return nil, e
	}
	dir := filepath.Join(p.Workspace, "fleet")
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return nil, e
	}
	if e := trusted(dir, true); e != nil {
		return nil, e
	}
	st, e := os.Stat(dir)
	if e != nil || st.Mode().Perm() != 0700 {
		return nil, ErrRecoveryRequired
	}
	if e = syncDir(p.Workspace); e != nil {
		return nil, e
	}
	if identity == nil {
		identity, e = fleetIdentityLock(limits)
		if e != nil {
			return nil, e
		}
	} else if !fleetIdentityIntact(identity, limits) {
		return nil, ErrRecoveryRequired
	}
	lock, e := persistentLock(dir)
	if e != nil {
		return nil, e
	}
	if e = recoveryAdmissionFence(p); e != nil {
		lock.Close()
		return nil, e
	}
	if e = bindFleetWorkspace(p); e != nil {
		lock.Close()
		return nil, e
	}
	service, cancel := context.WithCancel(ctx)
	f := &PersistentFleet{ctx: service, cancel: cancel, p: p, limits: limits, dir: dir, lock: lock, identityLock: identity, managers: map[string]*PersistentManager{}}
	identity = nil // The fleet now owns the original open file description.
	f.ancestorMemory = fleetAncestorObserver(p)
	entries, e := f.entries()
	if e != nil {
		lock.Close()
		f.identityLock.Close()
		cancel()
		return nil, e
	}
	active, _, uncertain := f.usage(entries)
	if uncertain != nil || active > 0 {
		if e = f.acquireRuntime(); e != nil {
			f.Close()
			return nil, e
		}
	}
	return f, nil
}
func fleetMode(mode string) string {
	if mode == "" {
		return "isolated_no_nic"
	}
	return mode
}

// validRouteRecord is the per-record rule of a route, live or retired
// (fleet_route_retired.go): the same fields bind both forms.
func (f *PersistentFleet) validRouteRecord(v fleetEntry, id string) bool {
	return v.Version == 1 && (v.RestoreManifestSHA256 == "" || digestPattern.MatchString(v.RestoreManifestSHA256)) && validRuntimeProfile(v.RuntimeProfile, v.RuntimeProfileSHA256) && v.OperationID == id && operationPattern.MatchString(v.OperationID) && operationPattern.MatchString(v.Owner) && digestPattern.MatchString(v.CommandSHA256) && v.ProfileSHA256 == profileHash(f.p) && v.RuntimeUID >= f.limits.UIDBase && v.RuntimeUID < f.limits.UIDBase+1024 && v.RuntimeGID == f.limits.GIDBase+(v.RuntimeUID-f.limits.UIDBase) && (v.NetworkMode == "isolated_no_nic" || v.NetworkMode == "restricted_ipv4_egress")
}

// Accounting is reconstructed from immutable routing records and exact root
// terminal/deletion proofs. Missing or ambiguous history reserves resources.
//
// SEC-90 slice 5g: an operation that holds the fleet directory (it read its
// routes below it) accounts below it too: the managers the accounting builds
// are built below that descriptor (resourceUsageAt, admissionAt), and the
// runtime lock's release reads the routes and builds them below it
// (releaseIdleAt). The forms without a descriptor (usage, resourceUsage,
// admission) build each manager through a pin of its own (f.manager), as
// before, for the operations that hold no fleet directory; releaseIdle pins
// the fleet directory once for its routes and its managers.
func (f *PersistentFleet) usage(entries map[string]fleetEntry) (int64, int64, error) {
	a, r, _, e := f.resourceUsage(entries)
	return a, r, e
}

// usageAt is usage below the fleet directory the caller holds.
func (f *PersistentFleet) usageAt(fleet *os.File, entries map[string]fleetEntry) (int64, int64, error) {
	a, r, _, e := f.resourceUsageAt(fleet, entries)
	return a, r, e
}

// resourceUsage is the accounting of an operation that holds no fleet
// directory: each manager it builds pins the fleet directory of its own.
func (f *PersistentFleet) resourceUsage(entries map[string]fleetEntry) (int64, int64, fleetResources, error) {
	return f.resourceUsageWith(entries, f.manager)
}

// resourceUsageAt is the accounting below the fleet directory the caller
// holds: the managers it builds are built below that descriptor.
func (f *PersistentFleet) resourceUsageAt(fleet *os.File, entries map[string]fleetEntry) (int64, int64, fleetResources, error) {
	return f.resourceUsageWith(entries, func(v fleetEntry) (*PersistentManager, error) { return f.managerAt(fleet, v) })
}

// resourceUsageWith is the accounting with the manager build given.
func (f *PersistentFleet) resourceUsageWith(entries map[string]fleetEntry, manager func(fleetEntry) (*PersistentManager, error)) (int64, int64, fleetResources, error) {
	aborts, abortErr := readPublicationImportAborts(f.p.Workspace)
	if abortErr != nil {
		return 0, 0, fleetResources{}, abortErr
	}
	checkpointOwners := map[string]checkpointProjection{}
	var held damageReservationsUsage
	checkpointDisk := int64(0)
	active := map[string]bool{}
	retained := map[string]bool{}
	deleted := map[string]bool{}
	for _, v := range entries {
		retained[v.Owner] = true
		if aborted, ok := aborts[v.Owner]; ok && aborted.Receipt != nil {
			spec := aborted.Abort.Spec
			if v.Owner != v.OperationID || spec.Restore.OperationID != v.Owner || spec.Restore.CommandSHA256 != v.CommandSHA256 || spec.Restore.ManifestSHA256 != v.RestoreManifestSHA256 {
				return 0, 0, fleetResources{}, ErrRecoveryRequired
			}
			if e := f.publicationAbortSettled(v, spec); e != nil {
				return 0, 0, fleetResources{}, e
			}
			deleted[v.Owner] = true
			continue
		}
		if _, err := os.Lstat(filepath.Join(f.dir, v.Owner, "checkpoint-cold-contained-recovery", "receipt.json")); err == nil {
			r, err := VerifyRecoveredCheckpointColdContainedHistory(f.ctx, filepath.Join(f.dir, v.Owner))
			if err != nil || r.Command.Cold.Identity.OperationID != v.OperationID || r.ColdCommandSHA256 != v.CommandSHA256 || r.TargetProfileSHA256 != profileHash(f.publicationAbortProfile(v)) {
				return 0, 0, fleetResources{}, ErrRecoveryRequired
			}
			deleted[v.Owner] = true
			continue
		} else if !os.IsNotExist(err) {
			return 0, 0, fleetResources{}, err
		}
		if _, err := os.Lstat(filepath.Join(f.dir, v.Owner, "checkpoint-cold-launch-recovery", "receipt.json")); err == nil {
			r, err := VerifyRecoveredCheckpointColdLaunchHistory(f.ctx, filepath.Join(f.dir, v.Owner))
			if err != nil || r.Command.Cold.Identity.OperationID != v.OperationID || r.ColdCommandSHA256 != v.CommandSHA256 || r.TargetProfileSHA256 != profileHash(f.publicationAbortProfile(v)) {
				return 0, 0, fleetResources{}, ErrRecoveryRequired
			}
			deleted[v.Owner] = true
			continue
		} else if !os.IsNotExist(err) {
			return 0, 0, fleetResources{}, err
		}
		if _, err := os.Lstat(filepath.Join(f.dir, v.Owner, "checkpoint-cold-disposal", "receipt.json")); err == nil {
			r, err := VerifyDisposedCheckpointColdHistory(f.ctx, filepath.Join(f.dir, v.Owner))
			if err != nil || r.Command.Cold.Identity.OperationID != v.OperationID || r.ColdCommandSHA256 != v.CommandSHA256 || r.TargetProfileSHA256 != profileHash(f.publicationAbortProfile(v)) {
				return 0, 0, fleetResources{}, ErrRecoveryRequired
			}
			deleted[v.Owner] = true
			continue
		} else if !os.IsNotExist(err) {
			return 0, 0, fleetResources{}, err
		}
		m, e := manager(v)
		if e != nil {
			return 0, 0, fleetResources{}, e
		}
		graph, seen := checkpointOwners[v.Owner]
		if !seen {
			var err error
			graph, err = f.fleetCheckpointUsage(entries, v.Owner, m.p)
			if err != nil {
				return 0, 0, fleetResources{}, err
			}
			if claim := graph.damageClaim; claim != nil {
				if err = held.add(entries, claim.Target); err != nil {
					return 0, 0, fleetResources{}, err
				}
				// Restore the source compute bit on this accounting copy only.
				graph.active = graph.damageSourceActive
			}
			checkpointOwners[v.Owner] = graph
			if graph.present {
				_, completed, err := checkpointCleanupCompleted(m.p, graph)
				if err == nil && !completed {
					_, completed, err = transitionCleanupCompleted(m.p, graph)
				}
				if err == nil && !completed {
					_, completed, err = ordinaryCleanupCompleted(f.ctx, m.p, graph)
				}
				if err != nil {
					return 0, 0, fleetResources{}, err
				}
				if completed {
					if graph.damageClaim != nil {
						return 0, 0, fleetResources{}, ErrRecoveryRequired
					}
					deleted[v.Owner] = true
				} else {
					checkpointDisk += graph.diskMiB
				}
			}
		}
		if deleted[v.Owner] {
			continue
		}
		if graph.present {
			pending := checkpointRoutePending(v, graph)
			if pending {
				lineage, err := readRestartLineage(m.p.Workspace)
				if err != nil {
					return 0, 0, fleetResources{}, err
				}
				if _, legacy := lineage.Records[v.OperationID]; legacy {
					pending = false
				}
			}
			if graph.active || pending {
				active[v.Owner] = true
			}
			if pending {
				claimed := false
				for _, o := range graph.owners {
					if o.Resume != nil && o.Resume.OperationID == v.OperationID {
						claimed = true
					}
				}
				for _, o := range graph.transitionOwners {
					if o.Resume.OperationID == v.OperationID {
						if o.Resume.CommandSHA256 != v.CommandSHA256 {
							return 0, 0, fleetResources{}, ErrRecoveryRequired
						}
						claimed = true
					}
				}
				if !claimed {
					shape := effectiveRuntimeProfile(v.RuntimeProfile)
					checkpointDisk += shape.MemoryMiB + shape.DiskMiB + 64
				}
			}
			continue
		}
		raw, e := readPersistentDeletionReceipt(m.p.Workspace, v.OperationID)
		if e == nil {
			var r DeleteReceipt
			if decode(raw, &r) != nil || !r.Valid() || r.OriginalOperationID != v.OperationID || r.CommandSHA256 != v.CommandSHA256 || r.ProfileSHA256 != profileHash(m.p) {
				return 0, 0, fleetResources{}, ErrRecoveryRequired
			}
			deleted[v.Owner] = true
			continue
		}
		if !os.IsNotExist(e) {
			return 0, 0, fleetResources{}, e
		}
		s, e := m.Inspect(f.ctx, v.OperationID)
		if e != nil {
			if errors.Is(e, ErrNotFound) {
				active[v.Owner] = true
				continue
			}
			return 0, 0, fleetResources{}, e
		}
		if s.CommandSHA256 != v.CommandSHA256 || s.ProfileSHA256 != profileHash(m.p) || !s.ValidObservation() {
			return 0, 0, fleetResources{}, ErrRecoveryRequired
		}
		if s.State != "stopped" {
			active[v.Owner] = true
		}
	}
	for owner := range deleted {
		if active[owner] {
			return 0, 0, fleetResources{}, ErrRecoveryRequired
		}
		delete(retained, owner)
	}
	resources := sumFleetResources(entries, active, retained)
	snapshots, _, err := f.snapshotUsage()
	if err != nil {
		return 0, 0, fleetResources{}, err
	}
	exports, err := f.exportUsage()
	if err != nil {
		return 0, 0, fleetResources{}, err
	}
	for owner, a := range f.checkpointActivities {
		if a.diskMiB > 0 {
			if _, persisted := checkpointOwners[owner].suspends[a.suspendID]; !persisted {
				checkpointDisk += a.diskMiB
			}
		}
	}
	resources.DiskMiB += snapshots + exports + checkpointDisk
	resources.VCPUs += held.compute.VCPUs
	resources.MemoryMiB += held.compute.MemoryMiB
	return int64(len(active) + len(held.ids)), int64(len(retained) + len(held.ids)), resources, nil
}

// admission is the admission of an operation that holds no fleet directory:
// each manager it builds pins the fleet directory of its own.
func (f *PersistentFleet) admission(entries map[string]fleetEntry, owner string, newOwner bool, shapes ...*runtimeprofile.Shape) error {
	return f.admissionWith(f.manager, entries, owner, newOwner, shapes...)
}

// admissionAt is the admission below the fleet directory the caller holds:
// the managers it builds are built below that descriptor.
func (f *PersistentFleet) admissionAt(fleet *os.File, entries map[string]fleetEntry, owner string, newOwner bool, shapes ...*runtimeprofile.Shape) error {
	return f.admissionWith(func(v fleetEntry) (*PersistentManager, error) { return f.managerAt(fleet, v) }, entries, owner, newOwner, shapes...)
}

// admissionWith is the admission with the manager build given.
func (f *PersistentFleet) admissionWith(manager func(fleetEntry) (*PersistentManager, error), entries map[string]fleetEntry, owner string, newOwner bool, shapes ...*runtimeprofile.Shape) error {
	if f.checkpointActivities[owner] != nil {
		return ErrBusy
	}
	aborts, err := readPublicationImportAborts(f.p.Workspace)
	if err != nil {
		return err
	}
	if _, aborted := aborts[owner]; aborted {
		return ErrProfileConflict
	}
	if pending, err := f.snapshotOwnerPending(owner); err != nil {
		return err
	} else if pending {
		return ErrRecoveryRequired
	}
	var shape *runtimeprofile.Shape
	if len(shapes) > 0 {
		shape = shapes[0]
	}
	_, _, resources, e := f.resourceUsageWith(entries, manager)
	if e != nil {
		return e
	}
	// A previously published but not started route already reserves a slot.
	already := false
	for _, v := range entries {
		if v.Owner == owner {
			m, e := manager(v)
			if e != nil {
				return e
			}
			s, e := m.Inspect(f.ctx, v.OperationID)
			if errors.Is(e, ErrNotFound) || (e == nil && s.State == "running") {
				already = true
			}
			if e != nil && !errors.Is(e, ErrNotFound) {
				return e
			}
		}
	}
	if !already {
		resources.VCPUs += effectiveRuntimeProfile(shape).VCPUs
		resources.MemoryMiB += effectiveRuntimeProfile(shape).MemoryBudgetMiB()
	}
	if newOwner {
		resources.DiskMiB += effectiveRuntimeProfile(shape).DiskBudgetMiB()
	}
	if !resources.fits(f.limits) {
		return ErrBusy
	}
	return f.qualificationResourceCapacity(resources.MemoryMiB, resources.DiskMiB)
}
func (f *PersistentFleet) acquireRuntime() error {
	if f.runtimeLock != nil {
		return nil
	}
	lock, e := persistentProfileLock(f.p)
	if e != nil {
		return e
	}
	if e = fleetLegacyClear(f.p, lock); e != nil {
		lock.Close()
		return e
	}
	f.runtimeLock = lock
	return nil
}

// releaseIdle releases the runtime lock when no owner is active, for the
// operations that hold no fleet directory: the routes are read and the
// managers built below one pin of the fleet directory of its own.
func (f *PersistentFleet) releaseIdle() {
	if f.qualification != nil {
		return
	}
	fleet, e := f.pinFleet()
	if e != nil {
		return
	}
	defer fleet.Close()
	f.releaseIdleAt(fleet)
}

// releaseIdleAt is releaseIdle below the fleet directory the caller holds.
func (f *PersistentFleet) releaseIdleAt(fleet *os.File) {
	if f.qualification != nil || len(f.damageAttempts) != 0 {
		return
	}
	entries, e := f.entriesAt(fleet)
	if e != nil {
		return
	}
	active, _, e := f.usageAt(fleet, entries)
	if e == nil && active == 0 && f.runtimeLock != nil {
		f.runtimeLock.Close()
		f.runtimeLock = nil
	}
}
func (f *PersistentFleet) Start(ctx context.Context, id, hash string) (PersistentStatus, error) {
	return f.StartNetwork(ctx, id, hash, "isolated_no_nic")
}
func (f *PersistentFleet) StartNetwork(ctx context.Context, id, hash, mode string) (PersistentStatus, error) {
	return f.StartProfile(ctx, id, hash, mode, nil)
}
func (f *PersistentFleet) StartProfile(ctx context.Context, id, hash, mode string, shape *runtimeprofile.Shape) (PersistentStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var zero PersistentStatus
	mode = fleetMode(mode)
	if f.closed || (shape != nil && !shape.Valid()) || !operationPattern.MatchString(id) || !digestPattern.MatchString(hash) || (mode != "isolated_no_nic" && mode != "restricted_ipv4_egress") || mode == "restricted_ipv4_egress" && !f.p.RestrictedNetwork {
		return zero, ErrInvalid
	}
	// SEC-90 slice 5f: the routes are read, the route written and the owner
	// workspace created below one pin of the fleet directory.
	fleet, e := f.pinFleet()
	if e != nil {
		return zero, e
	}
	defer fleet.Close()
	entries, e := f.entriesAt(fleet)
	if e != nil {
		return zero, e
	}
	v, exists := entries[id]
	if !exists {
		// W1 (docs/fleet-route-retention.md §3.3): a retired id is never new.
		if e = f.refuseRetiredRouteReuse(entries, id); e != nil {
			return zero, e
		}
		if e = ctx.Err(); e != nil {
			return zero, e
		}
	}
	uid, identityErr := f.routeIdentityAt(fleet, entries, id)
	if identityErr != nil {
		return zero, identityErr
	}
	if exists {
		uid = v.RuntimeUID
	}
	if uid >= f.limits.UIDBase+1024 {
		return zero, ErrRecoveryRequired
	}
	want := fleetEntry{RuntimeProfile: cloneRuntimeProfile(shape), RuntimeProfileSHA256: profileRuntimeHash(shape), RuntimeUID: uid, RuntimeGID: f.limits.GIDBase + (uid - f.limits.UIDBase), Version: 1, Owner: id, OperationID: id, CommandSHA256: hash, NetworkMode: mode, ProfileSHA256: profileHash(f.p)}
	if exists && !sameFleetEntry(v, want) {
		return zero, ErrProfileConflict
	}
	if exists {
		m, e := f.managerAt(fleet, v)
		if e != nil {
			return zero, e
		}
		s, e := m.Inspect(ctx, id)
		if e == nil {
			return s, nil
		}
		if !errors.Is(e, ErrNotFound) {
			return zero, e
		}
	}
	if !f.p.supportsRuntimeProfile(shape) {
		return zero, ErrProfileConflict
	}
	if e = f.acquireRuntime(); e != nil {
		return zero, e
	}
	defer f.releaseIdleAt(fleet)
	if e = f.admissionAt(fleet, entries, id, !exists, shape); e != nil {
		return zero, e
	}
	if !exists {
		if e = f.rootHistoryAdmission(); e != nil {
			return zero, e
		}
		// Admission may outlast the request. A route alone reserves compute
		// and disk, even if Start returns before recording its intent.
		if e = ctx.Err(); e != nil {
			return zero, e
		}
		v = want
		if e = f.writeRouteAt(fleet, id, v); e != nil {
			return zero, e
		}
	}
	m, e := f.managerAt(fleet, v)
	if e != nil {
		return zero, e
	}
	return m.Start(ctx, id, hash)
}
func (f *PersistentFleet) Restart(ctx context.Context, s RestartSpec) (PersistentStatus, error) {
	return f.RestartNetwork(ctx, s, "isolated_no_nic")
}
func (f *PersistentFleet) RestartNetwork(ctx context.Context, s RestartSpec, mode string) (PersistentStatus, error) {
	return f.RestartProfile(ctx, s, mode, nil)
}
func (f *PersistentFleet) RestartProfile(ctx context.Context, s RestartSpec, mode string, shape *runtimeprofile.Shape) (PersistentStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var zero PersistentStatus
	mode = fleetMode(mode)
	if f.closed || (shape != nil && !shape.Valid()) || !s.valid() {
		return zero, ErrInvalid
	}
	// SEC-90 slice 5f: the routes are read, the route written and the owner
	// workspace created below one pin of the fleet directory.
	fleet, e := f.pinFleet()
	if e != nil {
		return zero, e
	}
	defer fleet.Close()
	entries, e := f.entriesAt(fleet)
	if e != nil {
		return zero, e
	}
	if _, e = f.routeIdentityAt(fleet, entries, s.OperationID); e != nil {
		return zero, e
	}
	previous, ok := entries[s.PreviousOperationID]
	if !ok || previous.Owner != s.DiskOwnerOperationID || previous.CommandSHA256 != s.PreviousCommandSHA256 || previous.NetworkMode != mode || !sameRuntimeProfile(previous.RuntimeProfile, shape) {
		return zero, ErrProfileConflict
	}
	checkpointManager, err := f.managerAt(fleet, previous)
	if err != nil {
		return zero, err
	}
	if err = checkpointLifecycleFence(checkpointManager.p.Workspace); err != nil {
		return zero, err
	}
	if err = checkColdOrigin(ctx, checkpointManager.p.Workspace, profileHash(checkpointManager.p), s.ColdOrigin); err != nil {
		return zero, err
	}
	want := fleetEntry{RuntimeProfile: cloneRuntimeProfile(shape), RuntimeProfileSHA256: profileRuntimeHash(shape), RuntimeUID: previous.RuntimeUID, RuntimeGID: previous.RuntimeGID, Version: 1, Owner: previous.Owner, OperationID: s.OperationID, CommandSHA256: s.CommandSHA256, NetworkMode: mode, ProfileSHA256: profileHash(f.p)}
	existing, exists := entries[s.OperationID]
	if exists && !sameFleetEntry(existing, want) {
		return zero, ErrProfileConflict
	}
	m, e := f.managerAt(fleet, previous)
	if e != nil {
		return zero, e
	}
	if !exists {
		// W2: a retired copy of this exact restart is replayed from the
		// owner's records, never routed again.
		retired, e := f.retiredRouteReplay(entries, previous.Owner, want)
		if e != nil {
			return zero, e
		}
		if retired {
			if _, e = m.Inspect(ctx, s.OperationID); e != nil {
				if errors.Is(e, ErrNotFound) {
					return zero, ErrRecoveryRequired
				}
				return zero, e
			}
			return m.Restart(ctx, s)
		}
	}
	if exists {
		_, e := m.Inspect(ctx, s.OperationID)
		if e == nil {
			return m.Restart(ctx, s)
		}
		if !errors.Is(e, ErrNotFound) {
			return zero, e
		}
	}
	if !f.p.supportsRuntimeProfile(shape) {
		return zero, ErrProfileConflict
	}
	if e = f.acquireRuntime(); e != nil {
		return zero, e
	}
	defer f.releaseIdleAt(fleet)
	if e = f.admissionAt(fleet, entries, previous.Owner, false, shape); e != nil {
		return zero, e
	}
	if !exists {
		if e = f.rootHistoryAdmission(); e != nil {
			return zero, e
		}
		// A successor route reserves compute against the retained owner.
		if e = ctx.Err(); e != nil {
			return zero, e
		}
		if e = f.writeRouteAt(fleet, s.OperationID, want); e != nil {
			return zero, e
		}
	}
	return m.Restart(ctx, s)
}
func (f *PersistentFleet) lookup(id string) (*PersistentManager, fleetEntry, error) {
	var zero fleetEntry
	if !operationPattern.MatchString(id) {
		return nil, zero, ErrInvalid
	}
	// SEC-90 slice 5f: the routes are read and the owner workspace created
	// below one pin of the fleet directory.
	fleet, e := f.pinFleet()
	if e != nil {
		return nil, zero, e
	}
	defer fleet.Close()
	entries, e := f.entriesAt(fleet)
	if e != nil {
		return nil, zero, e
	}
	v, ok := entries[id]
	if !ok {
		return nil, zero, ErrNotFound
	}
	m, e := f.lookupManagerAt(fleet, entries, v)
	return m, v, e
}
func (f *PersistentFleet) Inspect(ctx context.Context, id string) (PersistentStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, v, e := f.lookup(id)
	if e == nil && f.checkpointActivities[v.Owner] != nil {
		return PersistentStatus{}, ErrBusy
	}
	if e != nil {
		return PersistentStatus{}, e
	}
	return m.Inspect(ctx, id)
}
func (f *PersistentFleet) Stop(ctx context.Context, id string) (PersistentStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, v, e := f.lookup(id)
	if e == nil && f.checkpointActivities[v.Owner] != nil {
		return PersistentStatus{}, ErrBusy
	}
	if e != nil {
		return PersistentStatus{}, e
	}
	defer f.releaseIdle()
	return m.Stop(ctx, id)
}
func (f *PersistentFleet) Delete(ctx context.Context, id, hash, deleteID string) (DeleteReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, v, e := f.lookup(id)
	if e != nil {
		return DeleteReceipt{}, e
	}
	if f.checkpointActivities[v.Owner] != nil {
		return DeleteReceipt{}, ErrBusy
	}
	if v.CommandSHA256 != hash {
		return DeleteReceipt{}, ErrProfileConflict
	}
	if pending, err := f.snapshotOwnerPending(v.Owner); err != nil {
		return DeleteReceipt{}, err
	} else if pending {
		return DeleteReceipt{}, ErrRecoveryRequired
	}
	defer f.releaseIdle()
	return m.Delete(ctx, id, hash, deleteID)
}
func (f *PersistentFleet) Close() error {
	f.mu.Lock()
	f.closed = true
	f.cancel()
	checkpointDone := make([]chan struct{}, 0, len(f.checkpointActivities))
	for _, a := range f.checkpointActivities {
		a.cancel()
		checkpointDone = append(checkpointDone, a.done)
	}
	exportDone := f.exportLease
	importDone := f.publicationImportLease
	var laneDone chan struct{}
	if f.qualification != nil {
		laneDone = f.qualification.done
	}
	f.mu.Unlock()
	for _, done := range checkpointDone {
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			return ErrBusy
		}
	}
	if exportDone != nil {
		select {
		case <-exportDone:
		case <-time.After(30 * time.Second):
			return ErrExportBusy
		}
	}
	if importDone != nil {
		select {
		case <-importDone:
		case <-time.After(30 * time.Second):
			// Retain fleet/manager locks while the old owner's I/O is uncertain.
			return ErrBusy
		}
	}
	if laneDone != nil {
		select {
		case <-laneDone:
		case <-time.After(30 * time.Second):
			return fmt.Errorf("qualification close wait deadline: %w", ErrRecoveryRequired)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var result error
	for _, attempt := range f.damageAttempts {
		result = errors.Join(result, attempt.fence())
	}
	for _, m := range f.managers {
		result = errors.Join(result, m.Close())
	}
	if f.qualification != nil && f.qualification.blocked {
		result = errors.Join(result, fmt.Errorf("qualification blocked (%s): %w", f.qualification.blockedAt, ErrRecoveryRequired))
	}
	if result == nil {
		for id, attempt := range f.damageAttempts {
			attempt.lock.Close()
			delete(f.damageAttempts, id)
		}
		if f.runtimeLock != nil {
			f.runtimeLock.Close()
			f.runtimeLock = nil
		}
		if f.lock != nil {
			f.lock.Close()
			f.lock = nil
		}
		if f.identityLock != nil {
			f.identityLock.Close()
			f.identityLock = nil
		}
	}
	return result
}

func fleetFits(l FleetLimits, active, retained int64) bool {
	return l.Valid() && active >= 0 && retained >= active && active <= l.VCPUs && active <= l.MemoryMiB/768 && retained <= l.DiskMiB/768
}

// Switching an existing workspace to fleet mode must not hide legacy ownership.
// Fully retired/deleted historical journals remain readable; retained disks or
// incomplete runtime intent require explicit migration/recovery instead.
//
// SEC-90 slice 5b: the history and the deletion journal are read below one
// pin of the workspace: a duplicate of lock, the workspace descriptor whose
// owner lock the caller holds (acquireRuntime, OpenRetainedRecoveryFleet), or
// the workspace opened by path when it holds none (NewPersistentFleet, before
// it takes any lock).
func fleetLegacyClear(p Profile, lock *os.File) error {
	m := &PersistentManager{ctx: context.Background(), p: p}
	root, e := pinPersistentWorkspace(lock, p.Workspace)
	if os.IsNotExist(e) {
		// A missing workspace holds no history and no deletion journal:
		// only the restart lineage can retain, as the path forms read it.
		retired, e := retiredRestartCount(p.Workspace, map[string]PersistentStatus{})
		if e != nil || retired != 0 {
			return ErrRecoveryRequired
		}
		return nil
	}
	if e != nil {
		return e
	}
	defer root.Close()
	journal, e := openPersistentJournalIfExists(root, persistentJournalName)
	if e != nil {
		return e
	}
	if journal != nil {
		defer journal.Close()
	}
	history, e := m.historyAt(journal, "")
	if e != nil {
		return e
	}
	count, e := m.retainedCountAt(root, history)
	if e != nil || count != 0 {
		return ErrRecoveryRequired
	}
	return nil
}

// ownerProfile is the owner runtime profile f.manager builds for route v
// (the tenant prune reads it without creating a manager): the fleet's, with
// the owner's workspace below the fleet directory (named by path, as the
// manager's own operations pin it) and the owner's runtime identity.
func (f *PersistentFleet) ownerProfile(v fleetEntry) Profile {
	p := f.p
	p.RuntimeProfile = cloneRuntimeProfile(v.RuntimeProfile)
	p.RuntimeProfileSHA256 = v.RuntimeProfileSHA256
	p.Workspace = filepath.Join(f.dir, v.Owner)
	p.UID = v.RuntimeUID
	p.GID = v.RuntimeGID
	p.PersistentNetworkMode = v.NetworkMode
	p.networkWorkspace = f.p.Workspace
	return p
}
