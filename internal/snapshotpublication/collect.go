package snapshotpublication

import (
	"context"
	"errors"
	"sort"

	"github.com/ccycv/agents-cloud/internal/snapshotexport"
)

// Remover deletes exactly one immutable object key. Absence must be reported as
// success so that a partially completed collection can be replayed. Remover is
// optional: publication and restore never require it.
type Remover interface {
	Delete(ctx context.Context, key string) error
}

// ErrRetained reports that collection stopped without deleting anything
// further because a reference could not be proven absent. Callers retain the
// tombstone and retry later; uncertainty never becomes deletion.
var ErrRetained = errors.New("snapshot publication collection retained uncertain objects")

const MaxCollectionProtectors = 1024

// ManifestRef identifies one publication manifest in the target's project.
// ManifestSHA256 pins verified publications; an empty pin is accepted only for
// protectors whose control-plane record never recorded a verified manifest
// (for example a dispatched cancellation that may have raced verification).
type ManifestRef struct {
	ID             string                    `json:"id"`
	Version        int                       `json:"version"`
	Source         snapshotexport.SourceSpec `json:"source"`
	ManifestSHA256 string                    `json:"manifest_sha256,omitempty"`
}

// CollectionPlan names one tombstoned target and every other publication in the
// same project whose manifest may still reference shared content-addressed
// chunks. The control plane must fence new uploads and target restores for the
// project before handing out a plan; the engine cannot observe those fences.
//
// Sweep marks a target whose chunk keys are unknown: a dispatched upload that
// was canceled may have written any subset of its chunks and possibly its
// manifest. Its target is never pinned. A sweep lists the project's chunk keys
// and deletes only keys that no manifest present in the project references.
// Sweep is omitted from JSON when false so existing plan digests are unchanged.
type CollectionPlan struct {
	Target     ManifestRef   `json:"target"`
	Protectors []ManifestRef `json:"protectors"`
	Sweep      bool          `json:"sweep,omitempty"`
}

// CollectionReport is bounded, non-secret evidence of a completed collection.
type CollectionReport struct {
	PublicationID          string `json:"publication_id"`
	ManifestSHA256         string `json:"manifest_sha256"`
	ManifestAbsentBefore   bool   `json:"manifest_absent_before"`
	TargetChunks           int    `json:"target_chunks"`
	DeletedChunks          int    `json:"deleted_chunks"`
	RetainedSharedChunks   int    `json:"retained_shared_chunks"`
	ProtectorsRead         int    `json:"protectors_read"`
	ProtectorsAbsent       int    `json:"protectors_absent"`
	ManifestDeleted        bool   `json:"manifest_deleted"`
	ManifestAbsenceChecked bool   `json:"manifest_absence_checked"`
	// Sweep reports only: TargetChunks counts every project chunk key listed,
	// and ForeignManifests counts listed manifests the plan did not name that
	// were nevertheless decoded and honored as protectors.
	Sweep            bool `json:"sweep,omitempty"`
	ForeignManifests int  `json:"foreign_manifests,omitempty"`
}

// Lister lists object keys under one project-scoped prefix in ascending order,
// strictly after startAfter (empty for the beginning), at most limit keys. more
// reports that further keys may follow. Listing is required only for sweeps.
type Lister interface {
	List(ctx context.Context, prefix, startAfter string, limit int) (keys []string, more bool, err error)
}

const (
	// MaxSweepChunkKeys bounds one sweep; a larger project is retained, never
	// partially reported as collected.
	MaxSweepChunkKeys = 1 << 20
	// MaxSweepManifests bounds the manifests a sweep honors.
	MaxSweepManifests = 2 * MaxCollectionProtectors
)

// Sweep window and listing page sizes; package tests shrink them to exercise
// multi-window sweeps.
var (
	sweepWindow = 65536
	sweepPage   = 1000
)

func (r ManifestRef) valid(project string, pinned bool) bool {
	if !idPattern.MatchString(r.ID) || r.Source.Validate() != nil || r.Source.ProjectID != project || (r.Version != snapshotexport.Version && r.Version != snapshotexport.VersionV2) {
		return false
	}
	if r.ManifestSHA256 == "" {
		return !pinned
	}
	return manifestDigestPattern.MatchString(r.ManifestSHA256)
}

// Valid checks bounds and same-project scope before any backend call. A sweep
// target is never pinned; any other target always is.
func (p CollectionPlan) Valid() bool {
	project := p.Target.Source.ProjectID
	if !p.Target.valid(project, !p.Sweep) || (p.Sweep && p.Target.ManifestSHA256 != "") || len(p.Protectors) > MaxCollectionProtectors {
		return false
	}
	seen := map[string]bool{p.Target.ID: true}
	for _, protector := range p.Protectors {
		if !protector.valid(project, false) || seen[protector.ID] {
			return false
		}
		seen[protector.ID] = true
	}
	return true
}

func manifestChunkKeys(project string, p VersionedPublication) []string {
	var keys []string
	if p.Version == snapshotexport.Version {
		for _, disk := range []snapshotexport.Disk{p.V1.Root, p.V1.Data} {
			for _, e := range disk.Extents {
				if e.Encoding != "zero" {
					keys = append(keys, chunkKey(project, e.SHA256))
				}
			}
		}
		return keys
	}
	for _, disk := range []snapshotexport.DiskV2{p.V2.Root, p.V2.Data} {
		for _, e := range disk.Extents {
			if e.Encoding != "zero" {
				keys = append(keys, versionedChunkKey(project, e))
			}
		}
	}
	return keys
}

// Collect deletes the target's chunk objects that no protector manifest
// references, then deletes the target manifest LAST and verifies its absence.
// A missing target manifest means a previous run completed (the manifest is
// always deleted last). Any protector that cannot be read, decoded, bound to its
// source, or matched to its pin aborts with ErrRetained before a deletion in
// this run. Deletions are idempotent; replay the SAME plan after any error.
func (e *Engine) Collect(ctx context.Context, remover Remover, plan CollectionPlan) (CollectionReport, error) {
	var report CollectionReport
	if e == nil || e.backend == nil || ctx == nil || remover == nil || !plan.Valid() {
		return report, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	if plan.Sweep {
		return e.sweep(ctx, remover, plan)
	}
	project := plan.Target.Source.ProjectID
	report.PublicationID = plan.Target.ID
	report.ManifestSHA256 = plan.Target.ManifestSHA256
	target, _, err := e.lookupVersioned(ctx, plan.Target.Source, plan.Target.ID, plan.Target.Version)
	if errors.Is(err, ErrNotFound) {
		report.ManifestAbsentBefore = true
		report.ManifestAbsenceChecked = true
		return report, nil
	}
	if err != nil {
		return report, errors.Join(ErrRetained, err)
	}
	if target.ManifestSHA256 != plan.Target.ManifestSHA256 {
		return report, errors.Join(ErrRetained, ErrConflict)
	}
	candidates := map[string]bool{}
	for _, key := range manifestChunkKeys(project, target) {
		candidates[key] = true
	}
	report.TargetChunks = len(candidates)
	// Mark: every protector is read completely before any sweep deletion. The
	// candidate set is bounded by one manifest; protectors are streamed one at a
	// time so memory does not grow with the number of protectors.
	for _, protector := range plan.Protectors {
		p, _, err := e.lookupVersioned(ctx, protector.Source, protector.ID, protector.Version)
		if errors.Is(err, ErrNotFound) && protector.ManifestSHA256 == "" {
			report.ProtectorsAbsent++
			continue
		}
		if err != nil {
			return report, errors.Join(ErrRetained, err)
		}
		if protector.ManifestSHA256 != "" && p.ManifestSHA256 != protector.ManifestSHA256 {
			return report, errors.Join(ErrRetained, ErrConflict)
		}
		report.ProtectorsRead++
		for _, key := range manifestChunkKeys(project, p) {
			if candidates[key] {
				candidates[key] = false
			}
		}
	}
	keys := make([]string, 0, len(candidates))
	for key, deletable := range candidates {
		if deletable {
			keys = append(keys, key)
		} else {
			report.RetainedSharedChunks++
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		if err := remover.Delete(ctx, key); err != nil {
			return report, err
		}
		report.DeletedChunks++
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	if err := remover.Delete(ctx, manifestKey(project, plan.Target.ID)); err != nil {
		return report, err
	}
	report.ManifestDeleted = true
	stream, err := e.backend.Open(ctx, manifestKey(project, plan.Target.ID))
	if stream != nil {
		stream.Close()
	}
	if !errors.Is(err, ErrNotFound) {
		if err == nil {
			err = ErrConflict
		}
		return report, err
	}
	report.ManifestAbsenceChecked = true
	return report, ctx.Err()
}
