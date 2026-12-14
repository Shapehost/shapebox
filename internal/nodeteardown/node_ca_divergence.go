package nodeteardown

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// The caller must independently retain the reviewed successor and pre-change
// observations. A node-writable rebind alone cannot establish what happened.
type nodeCAReview struct {
	Install              serviceinstall.Plan
	Completion, Baseline []byte // original complete.json and applicable teardown plan
	Successor            []byte
	Steps                []nodeCAObservation
}

type nodeCAObservation struct {
	Before, After                    serviceinstall.InstallRecord
	Reviewed, Rebind, File, Teardown []byte    // public plan, record, CA bytes and refused plan
	At                               time.Time // observed apply time, independent of the rebind
}

var errNodeCADivergence = errors.New("inconsistent or incomplete node CA replacement evidence")

// classifyNodeCADivergence checks consistency only. It never authenticates
// observations, attributes a replacement to the installer, or authorizes
// teardown. Limit this comparison to a first stage from a single PEM and an
// optional exact unstage, within one boot, before changing the leaf issuer.
func classifyNodeCADivergence(r nodeCAReview) (string, error) {
	const path = serviceinstall.TeardownConfigRoot + "/node-ca.pem"
	if len(r.Steps) < 1 || len(r.Steps) > 2 || len(r.Completion) > 1<<20 || serviceinstall.ValidatePlan(r.Install) != nil {
		return "", errNodeCADivergence
	}
	base, err := Decode(r.Baseline)
	if err != nil || !base.Applicable || base.Install.Shape != ShapeComplete || base.Install.PlanDigest != r.Install.Digest ||
		base.Install.CompleteSHA256 != FileSHA256(r.Completion) || base.CP.Enrollment != EnrollmentEnrolled || !nodeID.MatchString(base.CP.NodeID) || base.CP.Revoked {
		return "", errNodeCADivergence
	}
	done, err := serviceinstall.DecodeInstallCompletion(r.Install, r.Completion)
	if err != nil || !matchesNodeCAJSON(r.Completion, done) {
		return "", errNodeCADivergence
	}
	var original serviceinstall.InstallRecord
	for _, f := range done.Files {
		if f.Path == path {
			original = f
		}
	}
	if original.UID != 0 || original.GID != 0 || original.Device == 0 || original.Inode == 0 || !original.Stamp.Valid() || original.SHA256 != r.Install.NodeCA.SHA256 {
		return "", errNodeCADivergence
	}

	// Do not accept a missing, duplicated or contradictory attribution,
	// even in a plan with a recomputed digest.
	found := false
	for _, obj := range base.Objects {
		if obj.Path != path {
			continue
		}
		id := obj.Identity
		if found || obj.Class != ClassJournal || obj.State != "present" || id == nil || id.Type != "file" || id.Links != 1 ||
			id.Device != original.Device || id.Inode != original.Inode || id.Mode != original.Mode || id.UID != original.UID || id.GID != original.GID || id.SHA256 != original.SHA256 {
			return "", errNodeCADivergence
		}
		found = true
	}
	if !found {
		return "", errNodeCADivergence
	}
	previous := original
	var first []byte
	last := r.Install.CreatedAt
	var step string
	for i, o := range r.Steps {
		step = nodepki.NodeTrustStepStage
		if i == 1 {
			step = nodepki.NodeTrustStepUnstage
		}
		// Atomic replace must explain exactly the inode and content differences.
		if len(o.File) > nodepki.MaxPEMBytes {
			return "", errNodeCADivergence
		}
		expected := previous
		expected.Inode, expected.SHA256 = o.After.Inode, FileSHA256(o.File)
		if o.Before != previous || o.After != expected || expected.Inode == 0 || expected.Inode == previous.Inode || expected.Inode == original.Inode ||
			!o.At.After(last) {
			return "", errNodeCADivergence
		}
		p, err := Decode(o.Teardown)
		if err != nil || p.Applicable || p.Host != base.Host || p.Install != base.Install || p.CP != base.CP ||
			len(p.Unattributed) != 1 || p.Unattributed[0] != (Unattributed{Object: path, Reason: ReasonIdentityMismatch, Type: "file"}) {
			return "", errNodeCADivergence
		}
		for _, obj := range p.Objects {
			if obj.Path == path {
				return "", errNodeCADivergence
			}
		}
		record, err := nodeclient.DecodeNodeCARebind(o.Rebind)
		if err != nil || !matchesNodeCAJSON(o.Rebind, record) || record.Step != step || len(record.Removed) != 0 ||
			record.RecordedAt != o.At.UTC() || record.FromSHA256 != previous.SHA256 || FileSHA256(record.FromSet) != previous.SHA256 ||
			record.ToSHA256 != expected.SHA256 {
			return "", errNodeCADivergence
		}
		from, err := nodepki.ParseNodeTrust(record.FromSet)
		if err != nil {
			return "", errNodeCADivergence
		}
		to, err := nodepki.ParseNodeTrust(o.File)
		if err != nil {
			return "", errNodeCADivergence
		}
		if i == 0 {
			first = record.FromSet
			if from.Format != 1 || len(to.Members) != 2 || from.Members[0].ID != to.Members[0].ID || !bytes.Equal(to.Members[1].PEM(), r.Successor) {
				return "", errNodeCADivergence
			}
		} else if !bytes.Equal(record.FromSet, r.Steps[0].File) || !bytes.Equal(o.File, first) {
			return "", errNodeCADivergence
		}
		issuer := from.Members[0].ID.SPKISHA256
		if nodepki.CheckNodeTrustStep(step, from, to, nodepki.NodeTrustStepCheck{InstalledIssuer: &issuer, Now: o.At}) != nil {
			return "", errNodeCADivergence
		}
		report := to.Report(sha256.Sum256(o.File), &issuer)
		reviewed := nodeclient.TrustStagePlan{Step: step, FromSHA256: previous.SHA256, ToSHA256: expected.SHA256, Members: report.Members, InstalledIssuer: report.InstalledIssuerSPKISHA256, Removed: []string{}}
		if !matchesNodeCAJSON(o.Reviewed, reviewed) {
			return "", errNodeCADivergence
		}
		previous, last = expected, o.At
	}
	return step, nil
}

// Require the writer's exact encoding, including unique JSON fields.
func matchesNodeCAJSON(raw []byte, v any) bool {
	b, err := json.Marshal(v)
	return err == nil && bytes.Equal(raw, b)
}
