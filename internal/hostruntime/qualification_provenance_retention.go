package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// Qualification provenance retention.
//
// The node renews qualification about every 14.5 minutes and every renewal
// writes one capture (and, once the control plane accepts it, one
// acceptance). writeQualificationProvenance refuses a new capture once
// qualificationProvenanceMaxRecords exist, so without retention a node stops
// renewing after about 2.6 days.
//
// A capture is bound in exactly these places:
//
//   - as the current qualification: the newest accepted capture, and a
//     pending challenge's capture awaiting acceptance (the newest captures);
//   - as a transition target: a capture whose acceptance is still valid;
//   - as the historical source of a checkpoint (transition evidence and
//     launch, current-helper resume retirement, ordinary resume recovery):
//     a capture of the manifest's source node generation, completed by the
//     manifest's creation and accepted for the manifest's node by its
//     creation plus 5 s.
//
// The source binding is the only one that reaches arbitrarily far back, and
// every capture before a long-lived checkpoint satisfies it. To keep storage
// bounded the helper accepts as a source only one of the
// qualificationSourceWindow newest such captures (qualificationSourceWindowIDs).
// Retention and binding call the same function, so a capture outside every
// manifest's window can never bind as a source again: the window only moves
// to newer captures as acceptances arrive, never back.
//
// Retention therefore keeps:
//
//  1. the qualificationProvenanceRetainNewest newest captures (pending
//     challenges, the current qualification, a margin);
//  2. the newest accepted capture;
//  3. every capture whose acceptance was valid within
//     qualificationProvenanceAcceptedGrace;
//  4. the source window of every checkpoint manifest on disk, in any phase;
//  5. the capture of the challenge about to run.
//
// Everything else is superseded and unreferenced, and is removed together
// with its acceptance. Pruning runs only under the fleet lock, with no
// qualification run, checkpoint publication or prepared transition,
// retirement or recovery session in flight, and never on any doubt: an
// unreadable record or manifest leaves every file in place.
const (
	qualificationProvenanceRetainNewest  = 8
	qualificationProvenanceAcceptedGrace = time.Hour
	qualificationSourceWindow            = 2
)

// qualificationRetentionRecord is what the retention rule and the source
// window see of one capture. The acceptance is structurally bound to the
// capture; its issuer signature is not checked (retention has no issuer key).
// The binding paths separately require a signed acceptance for the capture
// they bind.
type qualificationRetentionRecord struct {
	ID          string
	SHA256      string
	Lane        string
	CompletedAt time.Time
	Accepted    *QualificationProvenanceAcceptance
}

// qualificationManifestRef is the part of a checkpoint manifest that selects
// its source capture.
type qualificationManifestRef struct {
	NodeID               string
	NodeGenerationSHA256 string
	CreatedAt            time.Time
}

func qualificationManifestRefOf(m checkpoint.Manifest) qualificationManifestRef {
	return qualificationManifestRef{NodeID: m.Source.NodeID, NodeGenerationSHA256: m.Source.NodeGenerationSHA256, CreatedAt: m.CreatedAt}
}

// qualificationNewestFirst orders captures by completion, newest first, with
// the challenge ID as a deterministic tie-break.
func qualificationNewestFirst(records []qualificationRetentionRecord) []qualificationRetentionRecord {
	out := append([]qualificationRetentionRecord(nil), records...)
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CompletedAt.Equal(out[j].CompletedAt) {
			return out[i].CompletedAt.After(out[j].CompletedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out
}

// qualificationSourceCandidate mirrors the helper's source binding checks
// (checkpoint_transition_evidence.go, checkpoint_transition_provenance.go,
// checkpoint_resume_retirement_current_linux.go,
// ordinary_resume_recovery_source_linux.go).
func qualificationSourceCandidate(r qualificationRetentionRecord, m qualificationManifestRef) bool {
	return r.Lane == m.NodeGenerationSHA256 && !r.CompletedAt.After(m.CreatedAt) && r.Accepted != nil && r.Accepted.NodeID == m.NodeID && !r.Accepted.AcceptedAt.After(m.CreatedAt.Add(5*time.Second))
}

// qualificationSourceWindowIDs returns the captures that may bind as the
// source of a checkpoint with manifest m, newest first.
func qualificationSourceWindowIDs(records []qualificationRetentionRecord, m qualificationManifestRef) []string {
	var out []string
	for _, r := range qualificationNewestFirst(records) {
		if len(out) == qualificationSourceWindow {
			break
		}
		if qualificationSourceCandidate(r, m) {
			out = append(out, r.ID)
		}
	}
	return out
}

// qualificationRetained returns the IDs of the captures retention keeps.
func qualificationRetained(records []qualificationRetentionRecord, manifests []qualificationManifestRef, running string, now time.Time) map[string]bool {
	keep := map[string]bool{}
	newestAccepted := false
	for i, r := range qualificationNewestFirst(records) {
		if i < qualificationProvenanceRetainNewest || r.ID == running {
			keep[r.ID] = true
		}
		if r.Accepted == nil {
			continue
		}
		if !newestAccepted {
			keep[r.ID], newestAccepted = true, true
		}
		if r.Accepted.ValidUntil.Add(qualificationProvenanceAcceptedGrace).After(now) {
			keep[r.ID] = true
		}
	}
	for _, m := range manifests {
		for _, id := range qualificationSourceWindowIDs(records, m) {
			keep[id] = true
		}
	}
	return keep
}

// qualificationCaptureScan is one complete, durable read of the capture
// directory.
type qualificationCaptureScan struct {
	records  []qualificationRetentionRecord
	orphans  []string // acceptance records whose capture is absent
	accepted []string // acceptance records present, by capture ID
}

// scanQualificationCaptures reads every capture and acceptance (each record's
// data fsynced, then one directory barrier). Any unexpected name or invalid
// record fails the scan. A missing directory is an empty scan.
func scanQualificationCaptures(ctx context.Context, root *qualificationWorkspacePin) (qualificationCaptureScan, error) {
	var out qualificationCaptureScan
	fd, err := root.captureDirectory(false)
	if err == unix.ENOENT {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	directory := os.NewFile(uintptr(fd), "qualification provenance retention")
	entries, err := directory.ReadDir(2*qualificationProvenanceMaxRecords + 1)
	directory.Close()
	if err != nil && err != io.EOF {
		return out, err
	}
	if len(entries) > 2*qualificationProvenanceMaxRecords {
		return out, ErrRecoveryRequired
	}
	captures := map[string]QualificationProvenance{}
	var acceptances []string
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		name := entry.Name()
		suffix := ".capture.json"
		if strings.HasSuffix(name, ".accepted.json") {
			suffix = ".accepted.json"
		} else if !strings.HasSuffix(name, suffix) {
			return out, ErrRecoveryRequired
		}
		id := strings.TrimSuffix(name, suffix)
		if !operationPattern.MatchString(id) || entry.Type()&os.ModeType != 0 {
			return out, ErrRecoveryRequired
		}
		if suffix == ".accepted.json" {
			acceptances = append(acceptances, id)
			continue
		}
		capture, err := readQualificationProvenanceData(root, id)
		if err != nil {
			return out, err
		}
		captures[id] = capture
	}
	accepted := map[string]*QualificationProvenanceAcceptance{}
	for _, id := range acceptances {
		capture, ok := captures[id]
		if !ok {
			out.orphans = append(out.orphans, id)
			continue
		}
		record, found, err := readQualificationAcceptanceData(root, capture)
		if err != nil {
			return out, err
		}
		if !found {
			return out, ErrRecoveryRequired
		}
		a := record.Acceptance
		accepted[id] = &a
		out.accepted = append(out.accepted, id)
	}
	// One directory barrier for every record read above (see scanJournal).
	if err := qualificationCaptureBarrier(root); err != nil {
		return out, err
	}
	for id, capture := range captures {
		out.records = append(out.records, qualificationRetentionRecord{ID: id, SHA256: capture.SHA256(), Lane: capture.Lane.hash(), CompletedAt: capture.CompletedAt, Accepted: accepted[id]})
	}
	sort.Strings(out.orphans)
	sort.Strings(out.accepted)
	return out, nil
}

// requireQualificationSourceWindow refuses a source capture that is not in
// the manifest's source window. It is called by every source binding after
// the capture and its signed acceptance were verified.
func requireQualificationSourceWindow(ctx context.Context, root *qualificationWorkspacePin, m checkpoint.Manifest, source QualificationProvenance) error {
	return requireQualificationSourceWindowRef(ctx, root, qualificationManifestRefOf(m), source)
}

func requireQualificationSourceWindowRef(ctx context.Context, root *qualificationWorkspacePin, m qualificationManifestRef, source QualificationProvenance) error {
	scan, err := scanQualificationCaptures(ctx, root)
	if err != nil {
		return err
	}
	id, sum := source.Receipt.OperationID, source.SHA256()
	for _, candidate := range qualificationSourceWindowIDs(scan.records, m) {
		if candidate != id {
			continue
		}
		for _, r := range scan.records {
			if r.ID == id && r.SHA256 == sum && sum != "" {
				return nil
			}
		}
	}
	return ErrRecoveryRequired
}

// pruneQualificationProvenance removes every capture retention does not keep,
// its acceptance, and acceptances whose capture is gone, then makes the
// removals durable with one directory fsync. The caller guarantees exclusive
// access to the capture directory. Each unlink is atomic and only ever
// removes an unreferenced complete record, so an interruption at any point
// (or a power cut that brings an unlinked name back) leaves a valid directory
// that a later prune finishes.
func pruneQualificationProvenance(ctx context.Context, root *qualificationWorkspacePin, manifests []qualificationManifestRef, running string, now time.Time) (int, error) {
	scan, err := scanQualificationCaptures(ctx, root)
	if err != nil {
		return 0, err
	}
	keep := qualificationRetained(scan.records, manifests, running, now)
	accepted := map[string]bool{}
	for _, id := range scan.accepted {
		accepted[id] = true
	}
	var names []string
	for _, r := range qualificationNewestFirst(scan.records) {
		if keep[r.ID] {
			continue
		}
		// The capture first: readers resolve a record by its capture, so the
		// pair leaves the reader's view in one step. A surviving acceptance
		// is an orphan the next prune removes.
		names = append(names, r.ID+".capture.json")
		if accepted[r.ID] {
			names = append(names, r.ID+".accepted.json")
		}
	}
	for _, id := range scan.orphans {
		names = append(names, id+".accepted.json")
	}
	if len(names) == 0 {
		return 0, nil
	}
	dir, err := root.captureDirectory(false)
	if err != nil {
		return 0, err
	}
	defer unix.Close(dir)
	for i, name := range names {
		if err := ctx.Err(); err != nil {
			return i, err
		}
		if err := durableNamespace("unlink", "qualification-prune:"+name, func() error { return unix.Unlinkat(dir, name, 0) }); err != nil {
			return i, err
		}
	}
	if err := durableSyncDir(dir, "qualification-prune"); err != nil {
		return len(names), err
	}
	return len(names), nil
}

// errQualificationPruneDeferred reports that pruning was skipped because
// something in flight may still bind a capture the rule cannot see.
var errQualificationPruneDeferred = errors.New("qualification provenance pruning deferred")

// pruneQualificationProvenanceLocked is called with f.mu held and no
// qualification run in progress, before the next capture is written.
func (f *PersistentFleet) pruneQualificationProvenanceLocked(ctx context.Context, entries map[string]fleetEntry, running string) error {
	if f.closed || f.qualification == nil {
		return ErrInvalid
	}
	// Profiles that never captured provenance have nothing to retain.
	if _, err := os.Lstat(filepath.Join(f.p.Workspace, "qualification-provenance")); os.IsNotExist(err) {
		return nil
	}
	if len(f.checkpointActivities) != 0 || len(f.transitionResumeSessions) != 0 || len(f.resumeRetirementSessions) != 0 || len(f.ordinaryRecoverySessions) != 0 {
		return errQualificationPruneDeferred
	}
	root, err := pinQualificationWorkspace(f.p.Workspace)
	if err != nil {
		return err
	}
	defer root.Close()
	manifests, err := f.qualificationManifestRefsLocked(ctx, entries)
	if err != nil {
		return err
	}
	_, err = pruneQualificationProvenance(ctx, root, manifests, running, time.Now().UTC())
	return err
}

// qualificationManifestRefsLocked lists every checkpoint manifest in every
// checkpoint store the fleet owns, whatever its ownership phase. A store
// directory whose manifest is gone (collection in progress) cannot bind a
// source and is skipped; anything else unexpected fails.
func (f *PersistentFleet) qualificationManifestRefsLocked(ctx context.Context, entries map[string]fleetEntry) ([]qualificationManifestRef, error) {
	workspaces := map[string]bool{f.p.Workspace: true}
	for _, v := range entries {
		workspaces[filepath.Join(f.dir, v.Owner)] = true
	}
	for _, m := range f.managers {
		workspaces[m.p.Workspace] = true
	}
	paths := make([]string, 0, len(workspaces))
	for w := range workspaces {
		paths = append(paths, w)
	}
	sort.Strings(paths)
	var out []qualificationManifestRef
	for _, w := range paths {
		refs, err := checkpointManifestRefs(ctx, filepath.Join(w, "checkpoint-artifacts"))
		if err != nil {
			return nil, err
		}
		out = append(out, refs...)
	}
	return out, nil
}

func checkpointManifestRefs(ctx context.Context, store string) ([]qualificationManifestRef, error) {
	fd, err := unix.Open(store, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	directory := os.NewFile(uintptr(fd), "checkpoint store")
	defer directory.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		return nil, ErrRecoveryRequired
	}
	names, err := directory.Readdirnames(4097)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) > 4096 {
		return nil, ErrRecoveryRequired
	}
	sort.Strings(names)
	var out []qualificationManifestRef
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !operationPattern.MatchString(name) {
			continue
		}
		dir, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		m, found, err := readCheckpointManifestFile(dir)
		unix.Close(dir)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		if m.CheckpointID != name {
			return nil, ErrRecoveryRequired
		}
		out = append(out, qualificationManifestRefOf(m))
	}
	return out, nil
}

func readCheckpointManifestFile(dir int) (checkpoint.Manifest, bool, error) {
	var m checkpoint.Manifest
	fd, err := unix.Openat(dir, "manifest.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		return m, false, nil
	}
	if err != nil {
		return m, false, err
	}
	file := os.NewFile(uintptr(fd), "checkpoint manifest")
	defer file.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Size < 1 || st.Size > checkpoint.MaxManifestBytes {
		return m, false, ErrRecoveryRequired
	}
	raw, err := io.ReadAll(io.LimitReader(file, checkpoint.MaxManifestBytes+1))
	if err != nil {
		return m, false, err
	}
	if json.Unmarshal(raw, &m) != nil || !m.Valid() {
		return checkpoint.Manifest{}, false, ErrRecoveryRequired
	}
	return m, true, nil
}
