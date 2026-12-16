package checkpointpublication

import (
	"errors"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Offline evidence checks for §4. Times are observations on the control
// plane clock. No guest, agent or provider timestamp can order these events.
var (
	ErrFenceContradicted  = errors.New("fence_contradicted")
	ErrFenceRequired      = errors.New("source_fence_required")
	ErrRelinquishRequired = errors.New("source_relinquish_required")
	ErrAmbiguous          = errors.New("source_outcome_ambiguous")
	ErrNotDurable         = errors.New("checkpoint_not_durable")
	ErrNotCurrent         = errors.New("checkpoint_not_current")
	ErrConsumed           = errors.New("checkpoint_consumed")
	fenceBootID           = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
)

type FenceIntent struct {
	Source                                                              ClassMember
	MachineID, CheckpointID, LocalManifestSHA256, DurableManifestSHA256 string
	BootID, GenerationSHA256, Nonce, RelinquishOperationID              string
	// ClosedAt is the cut-off for new execution authority. For a boot
	// change the final revocation follows acceptance of the boot report.
	ClosedAt, IntentAt, CheckedAt, RevokedAt time.Time
}

func (i FenceIntent) afterIntent(t time.Time) bool {
	return t.After(i.IntentAt) && !t.After(i.CheckedAt)
}

func (i FenceIntent) matches(m checkpoint.Manifest, pin string) bool {
	return m.Valid() && i.Source.valid() && i.Source.NodeID == m.Source.NodeID && i.Source.HostID == m.Compatibility.HostID &&
		i.MachineID == m.Source.MachineID && i.CheckpointID == m.CheckpointID && i.LocalManifestSHA256 == m.SHA256() &&
		publicationDigest.MatchString(pin) && i.DurableManifestSHA256 == pin &&
		validFenceBoot(i.BootID) && i.BootID == m.Compatibility.HostBootID && i.GenerationSHA256 == m.Source.NodeGenerationSHA256 &&
		acknowledgementID.MatchString(i.Nonce) && !i.ClosedAt.IsZero() && i.ClosedAt.Before(i.IntentAt) && i.IntentAt.Before(i.CheckedAt)
}
