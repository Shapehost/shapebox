package checkpointpublication

import (
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// BootEvidence checks offline E2 inputs. The caller supplies CP-authenticated
// certificate identity, acceptance time and the independent generation pin.
// ReenrolledFrom is the CP's verified link for a replacement node identity.
// HistoryCount covers distinct prior boot IDs across the source's enrollments,
// including refused reports. The current report must be excluded from this
// read. No field here grants admission or proves completeness by itself.
type BootEvidence struct {
	Source, Reporter                           ClassMember
	ReenrolledFrom                             *ClassMember
	Authenticated                              bool
	Nonce, CheckpointID                        string
	GenerationSHA256, AcceptedGenerationSHA256 string
	AcceptedAt                                 time.Time
	Report                                     hostruntime.GenerationObservation
	LastAcceptedBootID                         string
	HistoryComplete                            bool
	HistoryCount                               int
	SeenBootIDs                                []string
}

func validFenceBoot(id string) bool {
	return fenceBootID.MatchString(id) && id != "00000000-0000-0000-0000-000000000000" && id != "ffffffff-ffff-ffff-ffff-ffffffffffff"
}

func (b BootEvidence) check(i FenceIntent) error {
	if !i.Source.valid() || b.Source != i.Source || !b.Authenticated || !b.Reporter.valid() || b.Reporter.HostID != i.Source.HostID ||
		!acknowledgementID.MatchString(i.Nonce) || b.Nonce != i.Nonce || !acknowledgementID.MatchString(i.CheckpointID) || b.CheckpointID != i.CheckpointID ||
		i.ClosedAt.IsZero() || !i.ClosedAt.Before(i.IntentAt) || !i.afterIntent(b.AcceptedAt) ||
		!b.AcceptedAt.Before(i.RevokedAt) || i.RevokedAt.After(i.CheckedAt) {
		return ErrFenceContradicted
	}
	if b.Reporter == i.Source {
		if b.ReenrolledFrom != nil {
			return ErrFenceContradicted
		}
	} else if b.ReenrolledFrom == nil || *b.ReenrolledFrom != i.Source {
		return ErrFenceContradicted
	}
	g := b.Report.Generation
	if !publicationDigest.MatchString(i.GenerationSHA256) || b.GenerationSHA256 != i.GenerationSHA256 ||
		!b.Report.Valid() || g.MachineIDHash != i.Source.HostID || b.Report.SHA256 != b.AcceptedGenerationSHA256 ||
		b.AcceptedGenerationSHA256 == i.GenerationSHA256 || !validFenceBoot(g.BootID) ||
		!b.HistoryComplete || b.HistoryCount != len(b.SeenBootIDs) || b.HistoryCount == 0 {
		return ErrFenceContradicted
	}
	seen := make(map[string]bool, len(b.SeenBootIDs))
	for _, id := range b.SeenBootIDs {
		if !validFenceBoot(id) || id == g.BootID || seen[id] {
			return ErrFenceContradicted
		}
		seen[id] = true
	}
	if !seen[i.BootID] || !seen[b.LastAcceptedBootID] {
		return ErrFenceContradicted
	}
	return nil
}
