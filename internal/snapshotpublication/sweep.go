package snapshotpublication

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/shapehost/shapebox/internal/snapshotexport"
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
//     MaxSweepManifests, or a pinned plan protector that is not listed retains.
//     The complete listing is bound by digest into progress, and a resumed run
//     whose listing differs retains, so a manifest that appears after an
//     earlier run judged some keys is never missed silently;
//  3. for each window of listed chunk keys, mark the keys referenced by EVERY
//     protector (plan protectors with their pins, plus every listed foreign
//     manifest) before deleting any key in the window, then delete only keys
//     that no protector references. A listed manifest that later cannot be
//     read, even as absent, retains;
//  4. delete the target manifest last, if one was present, and verify absence.
//
// Marking and deletion of a window both checkpoint, so a project with any
// number of chunk keys, or more manifests than one run can read, converges
// over several bounded runs: a resumed run re-lists the recorded window, checks
// its digest, restores its marks and continues after the last applied
// manifest or deletion. Keys under the chunk prefix that do not have the
// publication chunk shape are never deleted. Every uncertainty returns
// ErrRetained before a deletion in the current window. The control plane
// fences every writer in the project for the whole collection, so the listing
// cannot race a new upload.
func (e *Engine) sweep(ctx context.Context, remover Remover, plan CollectionPlan, run CollectionRun) (CollectionReport, error) {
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
	var protectorKeys []string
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
		protectorKeys = append(protectorKeys, key)
	}
	if len(listed) > MaxSweepManifests {
		return report, errors.Join(ErrRetained, ErrConflict)
	}
	// A listed target that read as absent is just as uncertain as an
	// unlisted target that read successfully. Neither permits deletion.
	if present[plan.Target.ID] == report.ManifestAbsentBefore {
		return report, errors.Join(ErrRetained, ErrConflict)
	}
	for _, p := range plan.Protectors {
		if !present[p.ID] {
			if p.ManifestSHA256 != "" {
				return report, errors.Join(ErrRetained, ErrNotFound)
			}
			// A dispatched upload may have raced cancellation. Require the
			// exact key to agree with LIST before treating its chunks as free.
			if err := e.requireManifestAbsent(ctx, project, p.ID); err != nil {
				return report, errors.Join(ErrRetained, err)
			}
			report.ProtectorsAbsent++
		}
	}
	for _, p := range protectors {
		if p.planned != nil {
			report.ProtectorsRead++
		} else {
			report.ForeignManifests++
		}
	}
	// The target manifest is excluded: it is deleted last, possibly by a run
	// whose completion report was then lost.
	manifests := keysDigest(protectorKeys)
	fresh := run.From.Empty()
	if !fresh && run.From.ManifestsSHA256 != manifests {
		return report, errors.Join(ErrRetained, ErrConflict)
	}
	state := copyProgress(run.From)
	state.Sweep, state.ManifestsSHA256 = true, manifests
	pending := false
	checkpoint := func() error {
		if run.Checkpoint == nil || !pending {
			return nil
		}
		if err := run.Checkpoint(copyProgress(state)); err != nil {
			return errors.Join(errCheckpoint, err)
		}
		pending = false
		return nil
	}
	// stop reports work done so far before returning a non-retention error.
	stop := func(err error) (CollectionReport, error) {
		return report, errors.Join(err, checkpoint())
	}
	// retain refuses on a listing failure, unless the run was merely stopped.
	retain := func(err error) (CollectionReport, error) {
		if ctx.Err() != nil {
			return stop(ctx.Err())
		}
		return report, errors.Join(ErrRetained, err)
	}
	// A fresh sweep reads every protector at least once, even with no chunk
	// keys to judge, so an unreadable manifest always retains.
	checkedPlan := false
	for {
		var keys []string
		replaced := ""
		if state.Window != nil {
			w := state.Window
			keys, _, err = listWindow(ctx, lister, chunkPrefix(project), state.ChunkAfter, w.Keys)
			if err != nil {
				return retain(err)
			}
			if len(keys) != w.Keys || keys[len(keys)-1] != w.Last || keysDigest(keys) != w.KeysSHA256 {
				// The recorded window no longer lists the same keys, for example
				// because progress came from a restored older control-plane
				// backup after more keys were deleted. Its marks describe other
				// keys, so judge the window again from the cursor: a fresh window
				// is marked against every manifest before any deletion.
				replaced, state.Window = w.Last, nil
			}
		}
		if state.Window == nil {
			keys, _, err = listWindow(ctx, lister, chunkPrefix(project), state.ChunkAfter, run.window())
			if err != nil {
				return retain(err)
			}
			if len(keys) == 0 {
				if replaced != "" {
					// Nothing at or before the replaced window's last key remains.
					state.ChunkAfter = replaced
					pending = true
					if err := checkpoint(); err != nil {
						return report, err
					}
				}
				break
			}
			state.Window = &SweepWindow{Last: keys[len(keys)-1], Keys: len(keys), KeysSHA256: keysDigest(keys), Marked: base64.StdEncoding.EncodeToString(make([]byte, (len(keys)+7)/8))}
			if replaced != "" {
				pending = true
				if err := checkpoint(); err != nil {
					return report, err
				}
			}
		}
		w := state.Window
		marks, ok := decodeMarks(*w)
		if !ok || w.ManifestsApplied > len(protectors) || (w.MarksComplete && w.ManifestsApplied != len(protectors)) {
			return report, errors.Join(ErrRetained, ErrConflict)
		}
		saved := w.ManifestsApplied
		position := map[string]int{}
		for i, key := range keys {
			if sweepChunkName.MatchString(strings.TrimPrefix(key, chunkPrefix(project))) && strings.HasPrefix(key, chunkPrefix(project)) {
				position[key] = i
			}
		}
		// Mark: no deletion in this window until every manifest is applied.
		if !w.MarksComplete {
			if len(position) > 0 || (fresh && !checkedPlan) {
				read := 0
				for i := w.ManifestsApplied; i < len(protectors); i++ {
					if err := ctx.Err(); err != nil {
						return stop(err)
					}
					refs, err := e.sweepProtectorKeys(ctx, project, protectors[i])
					if err != nil && ctx.Err() != nil {
						return stop(ctx.Err())
					}
					if err != nil {
						// A listed manifest that cannot be read now, including one
						// that reads as absent, is uncertainty. Nothing in a fenced
						// project may delete a manifest during a sweep, so a vanished
						// manifest means a transient provider error, an inconsistent
						// listing, or a writer outside the fences: retain.
						return report, errors.Join(ErrRetained, err)
					}
					for _, key := range refs {
						if at, ok := position[key]; ok {
							setMark(marks, at)
						}
					}
					w.ManifestsApplied = i + 1
					w.Marked = base64.StdEncoding.EncodeToString(marks)
					pending = true
					if read++; read%run.manifestsPerCheckpoint() == 0 && i+1 < len(protectors) {
						if err := checkpoint(); err != nil {
							return report, err
						}
					}
				}
				checkedPlan = true
			}
			w.ManifestsApplied, w.MarksComplete = len(protectors), true
			w.Marked = base64.StdEncoding.EncodeToString(marks)
			pending = true
			if err := checkpoint(); err != nil {
				return report, err
			}
		}
		// The listing digest covers names only. Before deleting from a
		// resumed window, recheck previously applied plan protectors against
		// their pins and verify the saved marks still cover their references.
		// Keep foreign-manifest marking resumable across bounded runs.
		for _, protector := range protectors[:saved] {
			if protector.planned == nil {
				continue
			}
			if err := ctx.Err(); err != nil {
				return stop(err)
			}
			refs, err := e.sweepProtectorKeys(ctx, project, protector)
			if err != nil {
				return retain(err)
			}
			for _, key := range refs {
				if at, ok := position[key]; ok && !marked(marks, at) {
					return report, errors.Join(ErrRetained, ErrConflict)
				}
			}
		}
		// An owned key required either fresh marking or a recheck of all
		// saved plan protectors for this window.
		if len(position) > 0 {
			checkedPlan = true
		}
		// Delete. Each checkpoint folds the processed keys into the cumulative
		// counts, advances the cursor past them, and rebases the window on its
		// unprocessed remainder, which no deletion has touched, so a resumed
		// run lists exactly that remainder again.
		last, applied := w.Last, w.ManifestsApplied
		base, chunks, deleted, batch := 0, 0, 0, 0
		fold := func(upto int) {
			state.ListedChunks += chunks
			state.DeletedChunks += deleted
			state.RetainedSharedChunks += chunks - deleted
			chunks, deleted = 0, 0
			switch {
			case upto == len(keys):
				state.ChunkAfter, state.Window = last, nil
			case upto == base:
				return
			default:
				rest := keys[upto:]
				shifted := make([]byte, (len(rest)+7)/8)
				for j := range rest {
					if marked(marks, upto+j) {
						setMark(shifted, j)
					}
				}
				state.ChunkAfter = keys[upto-1]
				state.Window = &SweepWindow{Last: last, Keys: len(rest), KeysSHA256: keysDigest(rest), Marked: base64.StdEncoding.EncodeToString(shifted), ManifestsApplied: applied, MarksComplete: true}
			}
			base = upto
			pending = true
		}
		for i, key := range keys {
			_, owned := position[key]
			if owned && !marked(marks, i) {
				if err := ctx.Err(); err != nil {
					fold(i)
					return stop(err)
				}
				if err := remover.Delete(ctx, key); err != nil {
					fold(i)
					return stop(err)
				}
				deleted++
				batch++
			}
			if owned {
				chunks++
			}
			if batch >= run.deletesPerCheckpoint() && i+1 < len(keys) {
				batch = 0
				fold(i + 1)
				if err := checkpoint(); err != nil {
					return report, err
				}
			}
		}
		fold(len(keys))
		if err := checkpoint(); err != nil {
			return report, err
		}
	}
	if !checkedPlan {
		// Fresh empty sweep: prove every listed manifest is readable.
		// Resume after the final window: the listing only binds names.
		// Recheck planned protectors before deleting the target manifest.
		for _, p := range protectors {
			if !fresh && p.planned == nil {
				continue
			}
			if _, err := e.sweepProtectorKeys(ctx, project, p); err != nil {
				return report, errors.Join(ErrRetained, err)
			}
		}
	}
	report.TargetChunks, report.DeletedChunks, report.RetainedSharedChunks = state.ListedChunks, state.DeletedChunks, state.RetainedSharedChunks
	if err := ctx.Err(); err != nil {
		return stop(err)
	}
	if !report.ManifestAbsentBefore {
		if err := remover.Delete(ctx, manifestKey(project, plan.Target.ID)); err != nil {
			return stop(err)
		}
		report.ManifestDeleted = true
	}
	return report, e.verifyManifestAbsent(ctx, project, plan.Target.ID, &report)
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
