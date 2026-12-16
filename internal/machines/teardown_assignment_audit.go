package machines

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// A trusted off-database source must bind this entire scope, including the
// audit tip. The head read from the database under review is insufficient.
type teardownAssignmentAnchor = teardownproof.AssignmentAnchor

// Preimages of hashes in the audited history. Index by operation ID, never by
// the project or machine in a teardown export.
type teardownAssignmentRecords struct {
	Deletes  map[string][]byte // machine_deletions.runtime_receipt
	Commands map[string][]byte // operation.requested revision zero payload
}

type auditedAssignment struct {
	completion     audit.Row
	admissions     []audit.Row
	journal        bool
	pendingStop    string
	stopped        bool
	deleteAdmitted bool
	capture        string
}

// Snapshot deletion is independent of the source and fork lifetimes.
// A running fork can already have released its reference.
type auditedSnapshot struct {
	results         pairedAuditResults
	source          *auditedAssignment
	ready           bool
	deleteOperation string
	deleted         bool
}

// These offline v1/v2 preimages contain only objects and non-null
// scalars, with lower-case ASCII field names. Check each decoded key before
// unmarshalling into structs. Go otherwise folds key case and silently
// merges duplicate fields, even in a nested template or artifact manifest.
// Preserve jsonb object reordering and whitespace.
func assignmentObject(raw []byte) bool {
	if len(raw) > 65536 || !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var fields func(int) bool
	fields = func(depth int) bool {
		if depth > 4 { // command, template, runtime_profile, network
			return false
		}
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || name == "" || seen[name] {
				return false
			}
			for _, c := range name {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
					return false
				}
			}
			seen[name] = true
			value, err := d.Token()
			if err != nil || value == nil || value == json.Delim('[') || value == json.Delim('{') && !fields(depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim('}')
	}
	start, err := d.Token()
	if err != nil || start != json.Delim('{') || !fields(1) {
		return false
	}
	_, err = d.Token()
	return err == io.EOF
}

func decodeAssignmentObject(raw []byte, out any) bool {
	return assignmentObject(raw) && decodeStrictJSON(raw, out) == nil
}

func assignmentReceipt(r audit.Row, node string) string {
	var details struct {
		ReceiptSHA256 string `json:"receipt_sha256"`
	}
	if r.ActorKind != "node" || r.ActorID != node || r.AuthnMethod != "node_mtls" || len(r.NodeCertFingerprint) != 32 ||
		!decodeAssignmentObject(r.Details, &details) || !commandHash.MatchString(details.ReceiptSHA256) {
		return ""
	}
	return details.ReceiptSHA256
}

// Private offline comparison only. Reconstruct the ordinary non-journal set
// from the anchored history, without trusting the issuer's owner selection.
// Only return a digest for a nonempty set. No history is a refusal.
func teardownAssignmentDigest(anchor teardownAssignmentAnchor, rows []audit.Row, records teardownAssignmentRecords) (string, error) {
	return teardownAssignmentDigestAfter(anchor, rows, records, 0)
}

func teardownAssignmentDigestAfter(anchor teardownAssignmentAnchor, rows []audit.Row, records teardownAssignmentRecords, qualified int64) (string, error) {
	machines, _, err := auditedLifecycles(anchor, rows, qualified)
	if err != nil {
		return "", err
	}
	set := teardownproof.Assignments{Kind: teardownproof.AssignmentsKind, NodeID: anchor.NodeID,
		InstallPlanSHA256: anchor.InstallPlanSHA256, GenerationSHA256: anchor.GenerationSHA256}
	assignments := map[string]bool{}
	for _, m := range machines {
		if m.journal {
			continue
		}
		a, ok := m.ordinary(anchor, records, assignments)
		if !ok {
			return "", ErrConflict
		}
		set.Owners = append(set.Owners, a)
	}
	if len(set.Owners) == 0 {
		return "", ErrConflict
	}
	slices.SortFunc(set.Owners, func(a, b teardownproof.Assignment) int {
		return strings.Compare(a.OwnerOperationID, b.OwnerOperationID)
	})
	return set.SHA256(), nil
}

func (m *auditedAssignment) ordinary(anchor teardownAssignmentAnchor, records teardownAssignmentRecords, assignments map[string]bool) (teardownproof.Assignment, bool) {
	var zero teardownproof.Assignment
	done := m.completion
	digest, _ := hex.DecodeString(assignmentReceipt(done, anchor.NodeID))
	var deleted hostruntime.DeleteReceipt
	rawDelete := records.Deletes[done.OperationID]
	if !assignmentObject(rawDelete) || !teardownHashedJSON(rawDelete, digest, &deleted) || !deleted.Valid() || deleted.DeleteOperationID != done.OperationID {
		return zero, false
	}
	owner := m.admissions[0].OperationID
	previous, hash := "", ""
	var initial Command
	for i, r := range m.admissions {
		var c Command
		raw := records.Commands[r.OperationID]
		if !decodeAssignmentObject(raw, &c) || decodeStrictJSON(c.Artifacts, &hostruntime.RuntimeArtifacts{}) != nil || !c.Valid() || c.OperationID != r.OperationID || c.Action != r.Action ||
			c.NodeID != anchor.NodeID || c.NodeGeneration != anchor.GenerationSHA256 || c.MachineID != done.TargetID ||
			c.Generation != int64(i+1) || c.PreviousOperationID != previous || c.PreviousCommandSHA256 != hash ||
			c.ColdOrigin != nil || c.RestoreProjectID != "" || c.PublicationRestore != nil ||
			(i == 0 && c.Version != 1) || (i > 0 && (c.Version != 2 || c.DiskOwnerOperationID != owner)) {
			return zero, false
		}
		if assignments[c.AssignmentID] {
			return zero, false
		}
		assignments[c.AssignmentID] = true
		if i == 0 {
			initial = c
		} else {
			// Start copies the template and artifact manifest. Compare canonical
			// command hashes so jsonb key order and spacing are immaterial.
			expected := c
			expected.Template, expected.Artifacts = initial.Template, initial.Artifacts
			if expected.SHA256() != c.SHA256() {
				return zero, false
			}
		}
		previous, hash = c.OperationID, c.SHA256()
	}
	if previous != deleted.OriginalOperationID || hash != deleted.CommandSHA256 {
		return zero, false
	}
	return teardownproof.Assignment{OwnerOperationID: owner, ProjectID: done.ProjectID, MachineID: done.TargetID,
		HeadOperationID: previous, CommandSHA256: hash}, true
}

// Both comparisons require the complete anchored chain. A journal-only
// history still cannot produce an ordinary assignment digest.
func auditedLifecycles(anchor teardownAssignmentAnchor, rows []audit.Row, qualified int64) (map[string]*auditedAssignment, map[string]*auditedSnapshot, error) {
	if !text(anchor.NodeID, 128) || !commandHash.MatchString(anchor.InstallPlanSHA256) ||
		!commandHash.MatchString(anchor.GenerationSHA256) || anchor.Seq < 1 || anchor.Seq > audit.MaxAssignmentRows || int64(len(rows)) != anchor.Seq {
		return nil, nil, ErrConflict
	}
	v := audit.NewVerifier(1)
	machines := map[string]*auditedAssignment{}
	for _, r := range rows {
		v.Add(r)
		if v.Failed() {
			return nil, nil, ErrConflict
		}
		if r.Action != "machine.delete" || r.Outcome != "succeeded" || r.ActorID != anchor.NodeID {
			continue
		}
		if assignmentReceipt(r, anchor.NodeID) == "" ||
			r.TargetKind != "machine" || !commandID.MatchString(r.ProjectID) || !commandID.MatchString(r.TargetID) ||
			!commandID.MatchString(r.OperationID) || machines[r.TargetID] != nil || len(machines) >= 1024 {
			return nil, nil, ErrConflict
		}
		machines[r.TargetID] = &auditedAssignment{completion: r}
	}
	if v.Finish(anchor.Seq, anchor.Hash[:]).Failure != nil || len(machines) == 0 {
		return nil, nil, ErrConflict
	}

	// The actor on an admission is the user. Match by target even if the
	// project is different, so a change of project cannot hide a prior start.
	seen := map[string]bool{}
	captures := map[string]*auditedSnapshot{}
	for _, r := range rows {
		if r.Outcome == "succeeded" {
			switch r.Action {
			case "machine.stop":
				// A completion from this node must belong to a reviewed
				// machine, even if its deletion is missing from the chain.
				m := machines[r.TargetID]
				if m == nil && r.ActorID != anchor.NodeID {
					continue
				}
				if m == nil || r.TargetKind != "machine" || r.ProjectID != m.completion.ProjectID || r.Seq >= m.completion.Seq ||
					m.pendingStop == "" || r.OperationID != m.pendingStop || assignmentReceipt(r, anchor.NodeID) == "" {
					return nil, nil, ErrConflict
				}
				m.pendingStop, m.stopped = "", true
			case "machine.delete":
				if m := machines[r.TargetID]; m != nil && m.completion.Seq != r.Seq {
					return nil, nil, ErrConflict
				}
			case "snapshot.create", "snapshot.delete":
				snap := captures[r.TargetID]
				if snap == nil && r.ActorID != anchor.NodeID {
					continue
				}
				if snap == nil || snap.deleted || r.TargetKind != "snapshot" || r.ProjectID != snap.source.completion.ProjectID ||
					assignmentReceipt(r, anchor.NodeID) == "" {
					return nil, nil, ErrConflict
				}
				if r.Action == "snapshot.create" {
					if snap.ready || snap.source.capture == "" || r.OperationID != snap.source.capture {
						return nil, nil, ErrConflict
					}
					snap.source.capture = ""
					snap.results.captureID, snap.results.captureHash = r.OperationID, assignmentReceipt(r, anchor.NodeID)
					snap.ready = true
				} else {
					if snap.deleteOperation == "" || r.OperationID != snap.deleteOperation {
						return nil, nil, ErrConflict
					}
					snap.results.deleteID, snap.results.deleteHash = r.OperationID, assignmentReceipt(r, anchor.NodeID)
					snap.deleted = true
				}
			}
			continue
		}
		if r.Outcome != "accepted" {
			continue
		}
		machine := r.TargetID
		switch r.Action {
		case "snapshot.delete":
			snap := captures[r.TargetID]
			if snap == nil {
				continue
			}
			if !decodeAssignmentObject(r.Details, &struct{}{}) || !snap.ready || snap.deleteOperation != "" || r.TargetKind != "snapshot" || r.ProjectID != snap.source.completion.ProjectID ||
				r.ActorKind != "user" || r.ActorID == "" || !commandID.MatchString(r.OperationID) || seen[r.OperationID] {
				return nil, nil, ErrConflict
			}
			snap.deleteOperation = r.OperationID
			seen[r.OperationID] = true
			continue
		case "snapshot.create", "snapshot.restore":
			var details struct {
				MachineID string `json:"machine_id"`
			}
			if r.TargetKind != "snapshot" || !decodeAssignmentObject(r.Details, &details) || !commandID.MatchString(details.MachineID) {
				return nil, nil, ErrConflict
			}
			machine = details.MachineID
			// A local restore runs on the capture node. Its own deletion
			// must be in this history before we can set the fork aside.
			if r.Action == "snapshot.restore" && captures[r.TargetID] != nil && machines[machine] == nil {
				return nil, nil, ErrConflict
			}
		case "machine.create", "machine.start", "machine.stop", "machine.delete":
			if r.TargetKind != "machine" {
				return nil, nil, ErrConflict
			}
		default:
			continue
		}
		m := machines[machine]
		if m == nil {
			continue
		}
		if r.Seq <= qualified || m.deleteAdmitted || m.capture != "" || r.ProjectID != m.completion.ProjectID || r.ActorKind != "user" || r.ActorID == "" || r.Seq >= m.completion.Seq ||
			!commandID.MatchString(r.OperationID) || seen[r.OperationID] {
			return nil, nil, ErrConflict
		}
		seen[r.OperationID] = true
		switch r.Action {
		case "machine.create", "snapshot.restore":
			if len(m.admissions) != 0 {
				return nil, nil, ErrConflict
			}
			if r.Action == "machine.create" {
				var details struct {
					TemplateID string `json:"template_id"`
				}
				if !decodeAssignmentObject(r.Details, &details) || !text(details.TemplateID, 128) {
					return nil, nil, ErrConflict
				}
			} else {
				snap := captures[r.TargetID]
				if snap == nil || !snap.ready || snap.deleteOperation != "" || snap.source.completion.ProjectID != r.ProjectID {
					return nil, nil, ErrConflict
				}
				m.journal = true
			}
		case "machine.stop":
			if !decodeAssignmentObject(r.Details, &struct{}{}) || len(m.admissions) == 0 || m.pendingStop != "" || m.stopped {
				return nil, nil, ErrConflict
			}
			m.pendingStop = r.OperationID
			continue
		case "machine.start":
			if !decodeAssignmentObject(r.Details, &struct{}{}) || !m.stopped {
				return nil, nil, ErrConflict
			}
			m.stopped = false
		case "snapshot.create":
			if !m.stopped || !commandID.MatchString(r.TargetID) || captures[r.TargetID] != nil {
				return nil, nil, ErrConflict
			}
			m.journal = true
			m.capture = r.OperationID
			captures[r.TargetID] = &auditedSnapshot{source: m}
			continue
		case "machine.delete":
			var details struct {
				Stop *string `json:"stop_operation_id"`
			}
			if len(m.admissions) == 0 || r.OperationID != m.completion.OperationID || !decodeAssignmentObject(r.Details, &details) {
				return nil, nil, ErrConflict
			}
			// Delete can admit its own stop, inherit an outstanding user stop,
			// or find an already stopped machine with no stop operation.
			if details.Stop != nil {
				if !commandID.MatchString(*details.Stop) || seen[*details.Stop] || m.pendingStop != "" || m.stopped {
					return nil, nil, ErrConflict
				}
				m.pendingStop = *details.Stop
				seen[*details.Stop] = true
			}
			m.deleteAdmitted = true
			continue
		}
		if len(m.admissions) >= 1024 {
			return nil, nil, ErrConflict
		}
		m.admissions = append(m.admissions, r)
	}
	for _, snap := range captures {
		if !snap.deleted {
			return nil, nil, ErrConflict
		}
	}
	for _, m := range machines {
		if !m.deleteAdmitted || m.pendingStop != "" || m.capture != "" {
			return nil, nil, ErrConflict
		}
		if m.journal {
			// A spontaneous terminal stop is unsupported for a fork, even
			// if the corresponding deletion succeeded.
			if m.admissions[0].Action == "snapshot.restore" && !m.stopped {
				return nil, nil, ErrConflict
			}
		}

	}
	return machines, captures, nil
}
