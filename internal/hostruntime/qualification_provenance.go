package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"time"
)

// QualificationProvenance is captured by the privileged helper during a fresh
// qualification. It is not an acceptance receipt or transition launch authority.
// The ordinary smoke receipt remains unchanged and has no hash cycle with it.
type QualificationProvenance struct {
	Version           int                      `json:"version"`
	Root              HostGeneration           `json:"root"`
	Lane              HostGeneration           `json:"lane"`
	RootCompatibility checkpoint.Compatibility `json:"root_compatibility"`
	LaneCompatibility checkpoint.Compatibility `json:"lane_compatibility"`
	Receipt           Receipt                  `json:"receipt"`
	ReceiptSHA256     string                   `json:"receipt_sha256"`
	StartedAt         time.Time                `json:"started_at"`
	CompletedAt       time.Time                `json:"completed_at"`
}

func (p QualificationProvenance) RootToLaneBindingSHA256() string {
	return checkpointPrelaunchHash("agents-cloud/qualification-root-lane-binding/v1", struct {
		Root string `json:"root"`
		Lane string `json:"lane"`
	}{p.Root.hash(), p.Lane.hash()})
}
func (p QualificationProvenance) Valid() bool {
	env := CheckpointTransitionEnvironment{Root: p.Root, Qualification: p.Lane, Compatibility: p.RootCompatibility, RootToLaneBindingSHA256: p.RootToLaneBindingSHA256(), ProvenanceSHA256: p.ReceiptSHA256}
	return p.Version == 1 && sameQualificationHostCompatibility(p.RootCompatibility, p.LaneCompatibility) && transitionEnvironmentValid(env) && p.Receipt.ValidQualificationEvidence() && p.Receipt.HostGeneration != nil && p.Receipt.GenerationSHA256 == p.Lane.hash() && p.Receipt.HostGeneration.hash() == p.Lane.hash() && p.ReceiptSHA256 == snapshotHash(p.Receipt) && checkpointTime(p.StartedAt) && checkpointTime(p.CompletedAt) && !p.Receipt.StartedAt.Before(p.StartedAt) && !p.CompletedAt.Before(p.Receipt.CompletedAt) && p.CompletedAt.Sub(p.StartedAt) <= 10*time.Minute && checkpointPrelaunchBounded(p)
}
func (p QualificationProvenance) SHA256() string {
	if !p.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/qualification-provenance/v1", p)
}

// EnvironmentForCompatibility resolves only an actually observed device layout.
func (p QualificationProvenance) EnvironmentForCompatibility(c checkpoint.Compatibility) (CheckpointTransitionEnvironment, error) {
	if !p.Valid() || (c != p.RootCompatibility && c != p.LaneCompatibility) {
		return CheckpointTransitionEnvironment{}, ErrRecoveryRequired
	}
	return CheckpointTransitionEnvironment{Root: p.Root, Qualification: p.Lane, Compatibility: c, RootToLaneBindingSHA256: p.RootToLaneBindingSHA256(), ProvenanceSHA256: p.SHA256()}, nil
}
func sameQualificationHostCompatibility(a, b checkpoint.Compatibility) bool {
	if !a.Valid() || !b.Valid() {
		return false
	}
	// Comparison only: root and lane genuinely observe different network layouts.
	a.DeviceLayoutSHA256 = ""
	b.DeviceLayoutSHA256 = ""
	return a == b
}

type qualificationProvenanceObserver func(context.Context, Profile) (HostGeneration, checkpoint.Compatibility, error)

// captureQualification never creates a provenance record for a historical
// receipt. A failed capture retains the ordinary smoke receipt for reconciliation.
func captureQualification(ctx context.Context, root, lane Profile, id string, observe qualificationProvenanceObserver, execute func(context.Context) (Receipt, error)) (Receipt, error) {
	var zero Receipt
	if !operationPattern.MatchString(id) || observe == nil || execute == nil {
		return zero, ErrInvalid
	}
	if _, e := lookup(ctx, lane, id); e == nil {
		return execute(ctx)
	} else if !errors.Is(e, ErrNotFound) {
		return zero, e
	}
	rootPin, e := pinQualificationWorkspace(root.Workspace)
	if e != nil {
		return zero, e
	}
	defer rootPin.Close()
	lanePin, e := pinQualificationWorkspace(lane.Workspace)
	if e != nil {
		return zero, e
	}
	defer lanePin.Close()
	started := time.Now().UTC()
	beforeRoot, compat, e := observe(ctx, root)
	if e != nil {
		return zero, e
	}
	beforeLane, laneCompat, e := observe(ctx, lane)
	if e != nil {
		return zero, e
	}
	if !sameQualificationHostCompatibility(compat, laneCompat) {
		return zero, ErrGenerationConflict
	}
	// Optional evidence availability never upgrades incomplete legacy profiles.
	// Such normal qualifications remain usable for same-stack operations only.
	if !rootPin.matches(beforeRoot) || !lanePin.matches(beforeLane) {
		return zero, ErrRecoveryRequired
	}
	if !transitionGenerationComplete(beforeRoot) || !transitionGenerationComplete(beforeLane) {
		return execute(ctx)
	}
	r, e := execute(ctx)
	if e != nil || !r.ValidQualificationEvidence() {
		return r, e
	}
	if r.OperationID != id {
		return r, ErrRecoveryRequired
	}
	afterRoot, afterCompat, e := observe(ctx, root)
	if e != nil {
		return r, e
	}
	afterLane, afterLaneCompat, e := observe(ctx, lane)
	if e != nil {
		return r, e
	}
	if !rootPin.matches(afterRoot) || !lanePin.matches(afterLane) || beforeRoot.hash() != afterRoot.hash() || beforeLane.hash() != afterLane.hash() || compat != afterCompat || laneCompat != afterLaneCompat {
		return r, ErrGenerationConflict
	}
	p := QualificationProvenance{Version: 1, Root: beforeRoot, Lane: beforeLane, RootCompatibility: compat, LaneCompatibility: laneCompat, Receipt: r, ReceiptSHA256: snapshotHash(r), StartedAt: started, CompletedAt: time.Now().UTC()}
	if !p.Valid() {
		return r, ErrRecoveryRequired
	}
	if e = writeQualificationProvenance(rootPin, p); e != nil {
		return r, e
	}
	return r, nil
}

// LookupQualificationProvenance is historical read-only evidence. A successful
// return never means the node was accepted or that either generation is current.
func (f *PersistentFleet) LookupQualificationProvenance(ctx context.Context, id string) (QualificationProvenance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lookupQualificationProvenanceLocked(ctx, id)
}
func (f *PersistentFleet) lookupQualificationProvenanceLocked(ctx context.Context, id string) (QualificationProvenance, error) {
	var p QualificationProvenance
	if f.closed || f.qualification == nil || !operationPattern.MatchString(id) {
		return p, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return p, e
	}
	root, e := pinQualificationWorkspace(f.p.Workspace)
	if e != nil {
		return p, e
	}
	defer root.Close()
	p, e = readQualificationProvenance(root, id)
	if e != nil {
		return p, e
	}
	if p.Root.ProfileSHA256 != profileHash(f.p) || p.Lane.ProfileSHA256 != profileHash(f.qualification.profile) {
		return QualificationProvenance{}, ErrRecoveryRequired
	}
	r, e := lookup(ctx, f.qualification.profile, id)
	if e != nil || snapshotHash(r) != p.ReceiptSHA256 {
		return QualificationProvenance{}, ErrRecoveryRequired
	}
	return p, nil
}
