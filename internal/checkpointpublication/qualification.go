package checkpointpublication

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hoststack"
)

var (
	ErrClassMismatch     = errors.New("class_mismatch")
	ErrClassUnqualified  = errors.New("class_unqualified")
	ErrSourceHost        = errors.New("target_is_source_host")
	ErrTargetUnavailable = errors.New("checkpoint_target_unavailable")
)

// ClassMember identifies an enrolled node and the helper's machine-ID digest.
// Neither identity is part of the class digest.
type ClassMember struct {
	NodeID, HostID string
}

func (m ClassMember) valid() bool {
	return acknowledgementID.MatchString(m.NodeID) && publicationDigest.MatchString(m.HostID)
}

// CanaryReceipt summarizes a synthetic, independently verified planned move.
// ReceiptSHA256 identifies the original receipt. No receipt is fetched here.
type CanaryReceipt struct {
	Source, Target                                  ClassMember
	Pool, ClassSHA256, ReceiptSHA256                string
	AdminCanary, PlatformProject, PlannedRelinquish bool
	Settled, ContinuityPassed                       bool
}

// ClassQualification describes the latest administrative record, separately
// from the two cited receipts. The caller supplies its current revocation state.
type ClassQualification struct {
	Pool, ClassSHA256               string
	AdminRecorded, Current, Revoked bool
	ReceiptSHA256                   [2]string
}

func (q ClassQualification) covers(pool, class string, receipts [2]CanaryReceipt) bool {
	if !q.AdminRecorded || !q.Current || q.Revoked || q.Pool != pool || q.ClassSHA256 != class {
		return false
	}
	for i, r := range receipts {
		if !publicationDigest.MatchString(r.ReceiptSHA256) || q.ReceiptSHA256[i] != r.ReceiptSHA256 ||
			r.Pool != pool || r.ClassSHA256 != class || !r.AdminCanary || !r.PlatformProject ||
			!r.PlannedRelinquish || !r.Settled || !r.ContinuityPassed {
			return false
		}
	}
	a, b := receipts[0], receipts[1]
	return a.ReceiptSHA256 != b.ReceiptSHA256 && a.Source.valid() && a.Target.valid() && a.Source.NodeID != a.Target.NodeID &&
		a.Source.HostID != a.Target.HostID && a.Source == b.Target && a.Target == b.Source
}

// ClassTarget combines the current qualification digest with the helper's
// independent observation. Placement and capacity are supplied test facts.
// Capacity must include RAM, vCPUs, disks and import staging.
type ClassTarget struct {
	Member                                       ClassMember
	Pool, QualifiedClassSHA256                   string
	Observed                                     Class
	Stack                                        hoststack.Status
	CheckpointImport                             int
	Ready, Qualified, NetworkQualified, Capacity bool
	Maintenance, Draining                        bool
}

// CheckCrossHostClass exercises §3.2 for ordinary cross-host moves offline.
// There is no bootstrap or return waiver. A nil error neither authorizes a
// transfer nor proves freshness, fencing, receipt provenance or a live hold.
func CheckCrossHostClass(m checkpoint.Manifest, platform, projectPool string, t ClassTarget, q ClassQualification, receipts [2]CanaryReceipt) error {
	class, err := targetClass(m, platform, projectPool, t.Member)
	if err != nil {
		return err
	}
	if m.Source.NodeID == t.Member.NodeID || m.Compatibility.HostID == t.Member.HostID {
		return ErrSourceHost
	}
	if err = checkObservedClass(class, t); err != nil {
		return err
	}
	if !q.covers(projectPool, class.SHA256(), receipts) {
		return ErrClassUnqualified
	}
	return checkTargetEligibility(projectPool, t)
}

func targetClass(m checkpoint.Manifest, platform, projectPool string, member ClassMember) (Class, error) {
	class, err := ClassFor(m, platform)
	if err != nil {
		return Class{}, err
	}
	source := ClassMember{NodeID: m.Source.NodeID, HostID: m.Compatibility.HostID}
	if !source.valid() || !member.valid() || projectPool == "" || len(projectPool) > 128 ||
		!utf8.ValidString(projectPool) || strings.TrimSpace(projectPool) != projectPool || strings.IndexFunc(projectPool, unicode.IsControl) >= 0 {
		return Class{}, ErrInvalid
	}
	return class, nil
}
func checkObservedClass(class Class, t ClassTarget) error {
	// Hash only the validated source tuple. An input digest alone cannot
	// stand in for the helper's fresh observation.
	digest := class.SHA256()
	if digest == "" || t.QualifiedClassSHA256 != digest || t.Observed != class {
		return ErrClassMismatch
	}
	return nil
}
func checkTargetEligibility(projectPool string, t ClassTarget) error {
	if t.Stack.State != hoststack.StateSanctioned || !t.Stack.Valid() {
		reason := hoststack.ReasonUnverified
		if t.Stack.State == hoststack.StateChanged && t.Stack.Valid() {
			reason = hoststack.ReasonChanged
		}
		return &hoststack.Refusal{Reason: reason}
	}
	if t.Pool != projectPool || !t.Ready || !t.Qualified || !t.NetworkQualified || !t.Capacity ||
		t.Maintenance || t.Draining || t.CheckpointImport != 1 {
		return ErrTargetUnavailable
	}
	return nil
}
