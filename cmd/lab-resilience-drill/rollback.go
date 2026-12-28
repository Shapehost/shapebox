package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Offline comparison for a modern source. Preserve the journal's Go JSON
// layout including field order. The operator supplies the independently
// retained registration, authenticated CP reply and two host observations.
// The inventory digests reference restricted evidence for separate review.
type rollbackComparison struct {
	Version         int                                        `json:"version"`
	Receipt         upgradegrant.RollbackReceipt               `json:"receipt"`
	ReceiptSHA256   string                                     `json:"receipt_sha256"`
	Registration    upgradegrant.RollbackHeartbeatRegistration `json:"registration"`
	Confirmation    upgradegrant.RollbackHeartbeatConfirmation `json:"confirmation"`
	Node            string                                     `json:"node_id"`
	Before          hostruntime.GenerationObservation          `json:"source"`
	After           hostruntime.GenerationObservation          `json:"restored"`
	PriorInvocation string                                     `json:"source_invocation"`
	Invocation      string                                     `json:"restored_invocation"`
	MarkerAbsent    bool                                       `json:"pending_marker_absent"`
	InventoryBefore string                                     `json:"fixture_inventory_before_sha256"`
	InventoryAfter  string                                     `json:"fixture_inventory_after_sha256"`
	DuplicateCheck  string                                     `json:"duplicate_runtime_check_sha256"`
}

const maxRollbackComparison = 128 << 10

var errRollbackComparison = errors.New("rollback evidence unavailable or inconsistent")

func reviewUpgradeRollback(in io.Reader, out io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(in, maxRollbackComparison+1))
	var c rollbackComparison
	if err != nil || len(raw) > maxRollbackComparison || json.Unmarshal(raw, &c) != nil {
		return errRollbackComparison
	}
	// Reject ambiguous, missing or extra fields, including nested duplicate
	// names. Allow formatting whitespace around the original fields.
	var compact bytes.Buffer
	canonical, err := json.Marshal(c)
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(canonical, compact.Bytes()) || !c.matches(time.Now()) {
		return errRollbackComparison
	}
	// No identity, host details, readiness or drill verdict in the result.
	const result = "{\"comparison\":\"consistent\",\"installed_acceptance\":\"not_assessed\"}\n"
	n, err := io.WriteString(out, result)
	if err != nil || n != len(result) {
		return errors.New("cannot write rollback comparison")
	}
	return nil
}

func (c rollbackComparison) matches(now time.Time) bool {
	r, h := c.Receipt, c.Registration
	if c.Version != 1 || !r.Valid() || !c.MarkerAbsent || !c.Before.Valid() || !c.After.Valid() ||
		c.Node != h.Node || !upgradegrant.ValidServiceInvocation(c.PriorInvocation) || c.PriorInvocation == c.Invocation ||
		!c.Confirmation.Matches(h, c.Invocation) || c.Confirmation.AcceptedAt.After(r.VerifiedAt) ||
		!r.VerifiedAt.Before(h.Expires) || r.VerifiedAt.After(now) {
		return false
	}
	for _, registration := range []upgradegrant.RollbackHeartbeatRegistration{h, c.Confirmation.Registration} {
		if registration.Intent.Location() != time.UTC || registration.RollbackIntent.Location() != time.UTC || registration.Expires.Location() != time.UTC {
			return false
		}
	}
	if c.Confirmation.AcceptedAt.Location() != time.UTC {
		return false
	}
	for _, digest := range []string{c.InventoryBefore, c.InventoryAfter, c.DuplicateCheck} {
		b, err := hex.DecodeString(digest)
		if err != nil || len(b) != sha256.Size || [32]byte(b) == [32]byte{} || hex.EncodeToString(b) != digest {
			return false
		}
	}
	raw, err := json.Marshal(r)
	sum := sha256.Sum256(raw)
	if err != nil || len(raw) > 16<<10 || hex.EncodeToString(sum[:]) != c.ReceiptSHA256 {
		return false
	}
	// Reconstruct the restored generation with only the new delegated inode.
	g := c.Before.Generation
	if !g.ValidQualificationGeneration() || !c.After.Generation.ValidQualificationGeneration() || g.CgroupInode == 0 || g.CgroupInode == r.RestoredCgroupInode {
		return false
	}
	g.CgroupInode = r.RestoredCgroupInode
	e := r.Evidence
	return e.Files[len(e.Files)-1].SHA256 != g.HelperSHA256 && c.Before.SHA256 == h.SourceGeneration && c.After.SHA256 == h.Generation &&
		g.SHA256() == h.Generation && r.Binding == h.Binding && r.LastStageSHA256 == h.RollbackIntentSHA256 &&
		e.FromGenerationSHA256 == h.SourceGeneration && e.ToGenerationSHA256 == h.Generation &&
		e.StageTimes[0].Equal(h.Intent) && e.StageTimes[len(e.StageTimes)-1].Equal(h.RollbackIntent)
}
