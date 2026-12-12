//go:build linux

package hostruntime

import (
	"encoding/json"
	"sort"
	"strings"
)

// validateQualificationProvenance accepts the root qualification-provenance
// directory as nonselected root context (CKP-06 P1,
// docs/design/reboot-inventory-remaining-families.md §3.3).
//
// Every qualification renewal writes <challenge>.capture.json here
// (writeQualificationProvenance), and after control-plane acceptance
// <challenge>.accepted.json (AcceptQualificationProvenance). Retention
// (pruneQualificationProvenance) removes a capture before its acceptance, so
// an acceptance without its capture is a closed state too.
//
// The adapter reads only the held snapshot. It accepts exactly the bytes those
// writers leave, and it refuses any other name, object or record with a typed
// reason. It never reads the qualification lane, calls the writers or the
// prune, or verifies an acceptance signature as authority. A capture holds no
// process identity. The nodes carry no edge, so the graph states only "these
// bytes were present". It never states which binary a helper PID ran
// (docs/reboot-inventory-reader.md). Captures from an earlier boot are
// accepted as observed. Registration derives nothing from them.
func (s *recoveryInventorySnapshot) validateQualificationProvenance(q RecoveryInventoryRequest, root RecoveryRootComponent) error {
	dir := qualificationProvenanceDirectory
	refuse := func(reason, name string) error { return &RecoveryInventoryRefusal{Reason: reason, Path: name} }
	directory, ok := s.dirs[dir]
	if !ok {
		return nil
	}
	// captureDirectory creates it root-owned 0700 and refuses anything else.
	if !directory.valid() || directory.UID != 0 || directory.Mode != 0700 {
		return refuse(RecoveryRefusalQualificationProvenanceRecord, dir)
	}
	for name := range s.dirs {
		if strings.HasPrefix(name, dir+"/") {
			return refuse(RecoveryRefusalQualificationProvenanceRecord, name)
		}
	}
	for name := range s.special {
		if strings.HasPrefix(name, dir+"/") {
			return refuse(RecoveryRefusalQualificationProvenanceRecord, name)
		}
	}
	captures := map[string]string{}
	acceptances := map[string]string{}
	var names []string
	for name := range s.files {
		if strings.HasPrefix(name, dir+"/") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		id, capture, ok := qualificationProvenanceRecordPath(name)
		if !ok {
			return refuse(RecoveryRefusalQualificationProvenanceRecord, name)
		}
		if capture {
			captures[id] = name
		} else {
			acceptances[id] = name
		}
	}
	// The writer refuses a capture once 256 exist, and any directory with
	// more than 512 entries.
	if len(captures) > qualificationProvenanceMaxRecords || len(names) > 2*qualificationProvenanceMaxRecords {
		return refuse(RecoveryRefusalQualificationProvenanceRecord, dir)
	}
	// record checks the object and returns its bytes. An empty record, or one
	// that is not complete JSON, is a write that never finished (or one its
	// writer emptied). It is typed apart from a record that is not the
	// writer's.
	record := func(name string, limit int64) ([]byte, error) {
		f := s.files[name]
		if f.used || f.raw == nil || f.node.UID != 0 || f.node.Mode != 0600 || f.node.Size > limit {
			return nil, refuse(RecoveryRefusalQualificationProvenanceRecord, name)
		}
		if len(f.raw) == 0 || !json.Valid(f.raw) {
			return nil, refuse(RecoveryRefusalUnfinishedQualificationProvenance, name)
		}
		return f.raw, nil
	}
	canonical := func(raw []byte, v any) bool {
		out, e := json.Marshal(v)
		return e == nil && string(out) == string(raw)
	}
	read := map[string]QualificationProvenance{}
	for _, name := range names {
		id, capture, _ := qualificationProvenanceRecordPath(name)
		if !capture {
			continue
		}
		raw, e := record(name, qualificationCaptureMaxBytes)
		if e != nil {
			return e
		}
		// readQualificationProvenance's exact rule. The writer wrote it only
		// while its root pin matched p.Root, so the capture names this root's
		// own inode.
		var p QualificationProvenance
		if decode(raw, &p) != nil || !p.Valid() || p.Receipt.OperationID != id || !canonical(raw, p) ||
			!p.Root.workspaceStamp().Matches(p.Root.WorkspaceDevice, s.liveDevice, s.liveStamp) || p.Root.WorkspaceInode != root.Identity.Inode {
			return refuse(RecoveryRefusalQualificationProvenanceRecord, name)
		}
		read[id] = p
	}
	for _, name := range names {
		id, capture, _ := qualificationProvenanceRecordPath(name)
		if capture {
			continue
		}
		raw, e := record(name, qualificationAcceptanceMaxBytes)
		if e != nil {
			return e
		}
		// readQualificationAcceptanceData's rule: structurally bound to its
		// capture, signature unverified. An orphan (its capture already
		// pruned) still names its challenge and this node. The grant lies
		// inside the acceptance window, as AcceptQualificationProvenance
		// requires (AcceptedQualificationProvenance.ValidFor) before it
		// writes; that bound needs no key.
		var a AcceptedQualificationProvenance
		if decode(raw, &a) != nil || a.Version != 1 || !a.Acceptance.Valid() || a.Acceptance.ChallengeID != id || a.Acceptance.NodeID != q.NodeID ||
			a.Grant.Payload.IssuedAt.Before(a.Acceptance.AcceptedAt) || a.Grant.Payload.ExpiresAt.After(a.Acceptance.ValidUntil) || !canonical(raw, a) {
			return refuse(RecoveryRefusalQualificationProvenanceRecord, name)
		}
		if p, ok := read[id]; ok && !a.Acceptance.ValidFor(p) {
			return refuse(RecoveryRefusalQualificationProvenanceRecord, name)
		}
	}
	for _, name := range names {
		if e := s.consume(name, "qualification-provenance", "", nil); e != nil {
			return e
		}
	}
	return nil
}
