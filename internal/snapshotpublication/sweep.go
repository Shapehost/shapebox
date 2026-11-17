package snapshotpublication

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/ccycv/agents-cloud/internal/snapshotexport"
)

var (
	sweepChunkName    = regexp.MustCompile(`^(?:raw|gzip)/[0-9a-f]{64}$`)
	sweepManifestName = regexp.MustCompile(`^([0-9a-f]{32})/manifest-v1\.json$`)
)

func chunkPrefix(project string) string    { return "projects/" + project + "/chunks/" }
func manifestPrefix(project string) string { return "projects/" + project + "/publications/" }

// sweepProtector is one manifest that must protect its chunks during a sweep.
// planned protectors are decoded against their control-plane source binding;
// foreign ones (present in the bucket, unknown to the plan) are decoded
// self-consistently and must name the same project.
type sweepProtector struct {
	id      string
	planned *ManifestRef
}

// sweep collects a target whose chunk keys are unknown (a dispatched upload that
// was canceled). It proceeds in bounded windows of listed chunk keys:
//
//  1. read the target manifest if present (it protects nothing);
//  2. list every manifest in the project; any unexpected key shape, more than
//     MaxSweepManifests, or a pinned plan protector that is not listed retains;
//  3. for each window of listed chunk keys, read EVERY protector completely
//     (plan protectors with their pins, plus every listed foreign manifest)
//     before deleting any key in the window, then delete only keys that no
//     protector references. A listed manifest that later cannot be read, even
//     as absent, retains;
//  4. delete the target manifest last, if one was present, and verify absence.
//
// Keys under the chunk prefix that do not have the publication chunk shape are
// never deleted. Every uncertainty returns ErrRetained before a deletion in the
// current window. The control plane fences every writer in the project for the
// whole run, so the listing cannot race a new upload.
func (e *Engine) sweep(ctx context.Context, remover Remover, plan CollectionPlan) (CollectionReport, error) {
	report := CollectionReport{PublicationID: plan.Target.ID, Sweep: true}
	lister, ok := remover.(Lister)
	if !ok {
		return report, errors.Join(ErrRetained, ErrInvalid)
	}
	project := plan.Target.Source.ProjectID
	target, _, err := e.lookupVersioned(ctx, plan.Target.Source, plan.Target.ID, plan.Target.Version)
	switch {
	case errors.Is(err, ErrNotFound):
		report.ManifestAbsentBefore = true
	case err != nil:
		return report, errors.Join(ErrRetained, err)
	default:
		report.ManifestSHA256 = target.ManifestSHA256
	}
	listed, err := listAll(ctx, lister, manifestPrefix(project), MaxSweepManifests+1)
	if err != nil {
		return report, errors.Join(ErrRetained, err)
	}
	planned := map[string]*ManifestRef{}
	for i := range plan.Protectors {
		planned[plan.Protectors[i].ID] = &plan.Protectors[i]
	}
	present := map[string]bool{}
	var protectors []sweepProtector
	for _, key := range listed {
		m := sweepManifestName.FindStringSubmatch(strings.TrimPrefix(key, manifestPrefix(project)))
		if m == nil || !strings.HasPrefix(key, manifestPrefix(project)) || present[m[1]] {
			return report, errors.Join(ErrRetained, ErrConflict)
		}
		present[m[1]] = true
		if m[1] == plan.Target.ID {
			continue
		}
		protectors = append(protectors, sweepProtector{id: m[1], planned: planned[m[1]]})
	}
	if len(listed) > MaxSweepManifests {
		return report, errors.Join(ErrRetained, ErrConflict)
	}
	if !report.ManifestAbsentBefore && !present[plan.Target.ID] {
		return report, errors.Join(ErrRetained, ErrConflict)
	}
	for _, p := range plan.Protectors {
		if !present[p.ID] {
			if p.ManifestSHA256 != "" {
				return report, errors.Join(ErrRetained, ErrNotFound)
			}
			report.ProtectorsAbsent++
		}
	}
	after, total, first := "", 0, true
	for {
		keys, more, err := listWindow(ctx, lister, chunkPrefix(project), after, sweepWindow)
		if err != nil {
			return report, errors.Join(ErrRetained, err)
		}
		candidates := map[string]bool{}
		for _, key := range keys {
			if sweepChunkName.MatchString(strings.TrimPrefix(key, chunkPrefix(project))) && strings.HasPrefix(key, chunkPrefix(project)) {
				candidates[key] = true
			}
		}
		total += len(candidates)
		if total > MaxSweepChunkKeys {
			return report, errors.Join(ErrRetained, ErrConflict)
		}
		if len(candidates) > 0 || first {
			for _, p := range protectors {
				refs, err := e.sweepProtectorKeys(ctx, project, p)
				if err != nil {
					// A listed manifest that cannot be read now, including one
					// that reads as absent, is uncertainty. Nothing in a fenced
					// project may delete a manifest during a sweep, so a vanished
					// manifest means a transient provider error, an inconsistent
					// listing, or a writer outside the fences: retain.
					return report, errors.Join(ErrRetained, err)
				}
				if first {
					if p.planned != nil {
						report.ProtectorsRead++
					} else {
						report.ForeignManifests++
					}
				}
				for _, key := range refs {
					if candidates[key] {
						candidates[key] = false
					}
				}
			}
			first = false
		}
		deletable := make([]string, 0, len(candidates))
		for key, ok := range candidates {
			if ok {
				deletable = append(deletable, key)
			} else {
				report.RetainedSharedChunks++
			}
		}
		sort.Strings(deletable)
		for _, key := range deletable {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			if err := remover.Delete(ctx, key); err != nil {
				return report, err
			}
			report.DeletedChunks++
		}
		report.TargetChunks = total
		if !more {
			break
		}
		after = keys[len(keys)-1]
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	if !report.ManifestAbsentBefore {
		if err := remover.Delete(ctx, manifestKey(project, plan.Target.ID)); err != nil {
			return report, err
		}
		report.ManifestDeleted = true
	}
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

// sweepProtectorKeys returns the chunk keys one protector references.
func (e *Engine) sweepProtectorKeys(ctx context.Context, project string, p sweepProtector) ([]string, error) {
	if p.planned != nil {
		v, _, err := e.lookupVersioned(ctx, p.planned.Source, p.id, p.planned.Version)
		if err != nil {
			return nil, err
		}
		if p.planned.ManifestSHA256 != "" && v.ManifestSHA256 != p.planned.ManifestSHA256 {
			return nil, ErrConflict
		}
		return manifestChunkKeys(project, v), nil
	}
	v, err := e.decodeForeignManifest(ctx, project, p.id)
	if err != nil {
		return nil, err
	}
	return manifestChunkKeys(project, v), nil
}

// decodeForeignManifest reads a manifest the control plane did not name (for
// example one written by an installation restored from an older backup). It
// must be canonical v1 or v2 JSON for this project; anything else retains.
func (e *Engine) decodeForeignManifest(ctx context.Context, project, id string) (VersionedPublication, error) {
	var empty VersionedPublication
	stream, err := e.backend.Open(ctx, manifestKey(project, id))
	if err != nil {
		if stream != nil {
			stream.Close()
		}
		return empty, err
	}
	if stream == nil {
		return empty, ErrConflict
	}
	raw, err := io.ReadAll(io.LimitReader(&boundedReader{ctx: ctx, reader: stream}, snapshotexport.MaxJSONBytes+1))
	closeErr := stream.Close()
	if err != nil || closeErr != nil {
		return empty, errors.Join(err, closeErr)
	}
	if len(raw) > snapshotexport.MaxJSONBytes {
		return empty, ErrConflict
	}
	if m, err := snapshotexport.Decode(bytes.NewReader(raw)); err == nil {
		canonical, err := m.Canonical()
		if err != nil || !bytes.Equal(canonical, raw) || m.ProjectID != project {
			return empty, ErrConflict
		}
		return VersionedPublication{ID: id, Version: snapshotexport.Version, ManifestSHA256: digest(raw), V1: &m}, nil
	}
	m, err := snapshotexport.DecodeV2(bytes.NewReader(raw))
	if err != nil {
		return empty, ErrConflict
	}
	canonical, err := m.Canonical()
	if err != nil || !bytes.Equal(canonical, raw) || m.ProjectID != project {
		return empty, ErrConflict
	}
	return VersionedPublication{ID: id, Version: snapshotexport.VersionV2, ManifestSHA256: digest(raw), V2: &m}, nil
}

// listWindow lists up to window keys after `after`, page by page. A provider
// that returns keys out of order, outside the prefix, or fails to advance is
// treated as unavailable.
func listWindow(ctx context.Context, lister Lister, prefix, after string, window int) ([]string, bool, error) {
	var out []string
	for len(out) < window {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		limit := sweepPage
		if window-len(out) < limit {
			limit = window - len(out)
		}
		keys, more, err := lister.List(ctx, prefix, after, limit)
		if err != nil {
			return nil, false, err
		}
		if len(keys) > limit || (more && len(keys) == 0) {
			return nil, false, ErrConflict
		}
		for _, key := range keys {
			if !strings.HasPrefix(key, prefix) || key <= after {
				return nil, false, ErrConflict
			}
			after = key
			out = append(out, key)
		}
		if !more {
			return out, false, nil
		}
	}
	return out, true, nil
}

func listAll(ctx context.Context, lister Lister, prefix string, limit int) ([]string, error) {
	keys, more, err := listWindow(ctx, lister, prefix, "", limit)
	if err != nil {
		return nil, err
	}
	if more {
		return nil, ErrConflict // more than limit keys: retain
	}
	return keys, nil
}
