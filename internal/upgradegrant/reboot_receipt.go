package upgradegrant

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"regexp"
	"strings"
	"time"
)

// RebootRollbackReceipt describes the distinct interrupted-swap recovery
// form. It proves no retained authority, boot continuity, service observation,
// qualification, or control-plane settlement by itself. Callers must establish
// those facts independently, including that both invocations are newly observed.
type RebootRollbackReceipt struct {
	RollbackReceipt
	RebootVersion       int       `json:"reboot_version"`
	PreviousBootID      string    `json:"previous_boot_id"`
	BootID              string    `json:"boot_id"`
	CheckpointSHA256    string    `json:"checkpoint_sha256"`
	DecisionSHA256      string    `json:"decision_sha256"`
	HelperInvocation    string    `json:"helper_invocation"`
	NodeInvocation      string    `json:"node_invocation"`
	HeartbeatSequence   int64     `json:"heartbeat_sequence"`
	QualificationSHA256 string    `json:"qualification_sha256"`
	RecoveredAt         time.Time `json:"recovered_at"`
}

var rebootReceiptBootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Valid checks the structural form and exact journal chain only. Retained
// receipts do not expire here; callers impose their live observation window.
// The ordinary rollback receipt and terminal-report validators remain separate.
func (r RebootRollbackReceipt) Valid() bool {
	if r.RebootVersion != 1 || !r.RollbackReceipt.MatchesSwappedHistory() || len(r.Evidence.Files) != 4 ||
		r.HeartbeatSequence <= 0 || !rebootReceiptBootID.MatchString(r.PreviousBootID) || !rebootReceiptBootID.MatchString(r.BootID) ||
		!ValidServiceInvocation(r.HelperInvocation) || !ValidServiceInvocation(r.NodeInvocation) {
		return false
	}
	identities := make(map[string]bool, 4)
	for _, value := range []string{strings.ReplaceAll(r.PreviousBootID, "-", ""), strings.ReplaceAll(r.BootID, "-", ""), r.HelperInvocation, r.NodeInvocation} {
		if value == strings.Repeat("0", 32) || identities[value] {
			return false
		}
		identities[value] = true
	}
	digests := []string{r.Binding.FromReceiptSHA256, r.Binding.PlanSHA256, r.Binding.AuthorizationSHA256,
		r.LastStageSHA256, r.Evidence.FromManifestSHA256, r.Evidence.ToManifestSHA256,
		r.Evidence.FromGenerationSHA256, r.Evidence.ToGenerationSHA256,
		r.CheckpointSHA256, r.DecisionSHA256, r.QualificationSHA256}
	for _, file := range r.Evidence.Files {
		digests = append(digests, file.SHA256)
	}
	seen := make(map[string]bool, len(digests))
	for _, digest := range digests {
		if !receiptDigest.MatchString(digest) || digest == strings.Repeat("0", 64) || seen[digest] {
			return false
		}
		seen[digest] = true
	}
	if r.RecoveredAt.IsZero() || r.RecoveredAt.Location() != time.UTC || r.RecoveredAt.Year() < 1 || r.RecoveredAt.Year() > 9999 ||
		r.RecoveredAt.Before(r.Evidence.StageTimes[6]) || r.RecoveredAt.After(r.Evidence.StageTimes[7]) || r.VerifiedAt.After(time.Now()) {
		return false
	}
	previous := r.Binding.PlanSHA256
	for _, name := range r.Stages {
		raw, err := json.Marshal(struct {
			Stage          string
			Binding        ReplayBinding
			PreviousSHA256 string
		}{name, r.Binding, previous})
		if err != nil {
			return false
		}
		digest := sha256.Sum256(raw)
		previous = hex.EncodeToString(digest[:])
	}
	return r.LastStageSHA256 == previous
}

// ParseRebootRollbackReceipt requires the exact canonical receipt encoding,
// bounded to the journal receipt limit. Reject duplicates, unknown members,
// aliases, explicit nulls, alternate ordering, and trailing data.
func ParseRebootRollbackReceipt(raw []byte) (RebootRollbackReceipt, bool) {
	var r RebootRollbackReceipt
	if len(raw) == 0 || len(raw) > 16<<10 || jsonv2.Unmarshal(raw, &r, jsonv2.RejectUnknownMembers(true)) != nil || !r.Valid() {
		return RebootRollbackReceipt{}, false
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) {
		return RebootRollbackReceipt{}, false
	}
	return r, true
}
