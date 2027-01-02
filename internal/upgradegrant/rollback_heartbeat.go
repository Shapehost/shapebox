package upgradegrant

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"time"
)

// RollbackHeartbeatRegistration is reviewed before starting the restored
// service. SourceGeneration belongs to the original signed grant. Generation
// includes the fresh delegated cgroup inode. The coordinator must authenticate
// the issuer head, grant, journal and installer independently of the node.
type RollbackHeartbeatRegistration struct {
	Node                 string
	Certificate          [32]byte
	Expires              time.Time
	Sequence             int64
	Generation           string
	SourceGeneration     string
	Binding              ReplayBinding
	IssuerHeadSHA256     string
	RollbackIntentSHA256 string
	Intent               time.Time
	RollbackIntent       time.Time
}

func (r RollbackHeartbeatRegistration) Valid() bool {
	if !heartbeatID.MatchString(r.Node) || r.Certificate == [32]byte{} || r.Sequence <= 0 ||
		r.Expires.IsZero() || r.Expires.Nanosecond() != 0 || r.Intent.IsZero() || r.RollbackIntent.IsZero() ||
		r.RollbackIntent.Before(r.Intent) || !r.RollbackIntent.Before(r.Expires) || r.Generation == r.SourceGeneration {
		return false
	}
	for _, digest := range []string{r.Generation, r.SourceGeneration, r.Binding.FromReceiptSHA256,
		r.Binding.AuthorizationSHA256, r.Binding.PlanSHA256, r.IssuerHeadSHA256, r.RollbackIntentSHA256} {
		if !receiptDigest.MatchString(digest) {
			return false
		}
	}
	return true
}

// RollbackHeartbeatConfirmation comes from the authenticated control plane.
// Invocation is learned on the first accepted POST after registration.
type RollbackHeartbeatConfirmation struct {
	Registration RollbackHeartbeatRegistration
	Invocation   string
	AcceptedAt   time.Time
}

// OperatorConfirmationRecord is the version 1 operator archive format.
// The control plane commits to its bytes without claiming operator custody.
type OperatorConfirmationRecord struct {
	Version      int
	Confirmation RollbackHeartbeatConfirmation
}

// OperatorArchive returns exactly the bytes retained by the operator. Pin
// instants in UTC so database and reviewed registration offsets cannot
// change the digest. The caller must independently verify the restart.
func (c RollbackHeartbeatConfirmation) OperatorArchive() ([]byte, bool) {
	r := &c.Registration
	r.Intent, r.RollbackIntent, r.Expires = r.Intent.UTC(), r.RollbackIntent.UTC(), r.Expires.UTC()
	c.AcceptedAt = c.AcceptedAt.UTC()
	if !c.Matches(*r, c.Invocation) {
		return nil, false
	}
	raw, err := json.Marshal(OperatorConfirmationRecord{Version: 1, Confirmation: c})
	if err != nil || len(raw) > 16<<10 {
		return nil, false
	}
	return raw, true
}

// Matches requires the caller's independent observation of the invocation
// started after dispatch. The caller still checks process continuity, marker
// absence and the live generation on the installed host.
func (c RollbackHeartbeatConfirmation) Matches(r RollbackHeartbeatRegistration, invocation string) bool {
	b := c.Registration
	// Compare instants without local time zones or monotonic clock readings.
	r.Expires, r.Intent, r.RollbackIntent = r.Expires.UTC(), r.Intent.UTC(), r.RollbackIntent.UTC()
	b.Expires, b.Intent, b.RollbackIntent = b.Expires.UTC(), b.Intent.UTC(), b.RollbackIntent.UTC()
	return r.Valid() && b == r && ValidServiceInvocation(invocation) && c.Invocation == invocation &&
		!c.AcceptedAt.IsZero() && !c.AcceptedAt.Before(r.RollbackIntent) && c.AcceptedAt.Before(r.Expires)
}

// ValidServiceInvocation checks the systemd invocation identifier shared by
// the installed service and the independent rollback observer.
func ValidServiceInvocation(invocation string) bool {
	return heartbeatID.MatchString(invocation) && invocation != "00000000000000000000000000000000"
}

// ParseRollbackCapabilities extracts ordinary heartbeat evidence. Callers
// bound and compare both the original request and the inventory echo.
// Inventory alone cannot prove duplicate-free input. Even a null
// service_upgrade is inconsistent with a marker-free rollback.
func ParseRollbackCapabilities(raw []byte) (generation, invocation string, ok bool) {
	generation, invocation, ok = parseMarkerFreeCapabilities(raw)
	if !ok || invocation == "" {
		return "", "", false
	}
	return generation, invocation, true
}

// ParseQualificationCapabilities reads the current inventory for an
// administrator. An enrolled node emits the invocation only on its first
// startup heartbeat. A later heartbeat can retain a valid qualification
// but cannot supply evidence of a restart.
func ParseQualificationCapabilities(raw []byte) (generation, invocation string, ok bool) {
	if len(raw) > 16<<10 {
		return "", "", false
	}
	return parseMarkerFreeCapabilities(raw)
}

func parseMarkerFreeCapabilities(raw []byte) (generation, invocation string, ok bool) {
	fields, valid := upgradeFields(raw, "host_generation_sha256", "service_upgrade", "service_invocation_id")
	if !valid {
		return "", "", false
	}
	if _, present := fields["service_upgrade"]; present {
		return "", "", false
	}
	if jsonv2.Unmarshal(fields["host_generation_sha256"], &generation) != nil || !receiptDigest.MatchString(generation) {
		return "", "", false
	}
	if value, present := fields["service_invocation_id"]; present &&
		(jsonv2.Unmarshal(value, &invocation) != nil || !ValidServiceInvocation(invocation)) {
		return "", "", false
	}
	return generation, invocation, true
}
