package nodeteardown

import (
	"context"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Private portable review only. The reader must independently establish
// complete workspace coverage, including absence of a paired journal, and
// verify installed trust and the accepted qualification on each read.
// No signed owner selection or assignment digest is supplied to it.
type ordinaryObservation struct {
	NoPairedHistory                              bool
	QualificationReceiptSHA256, GenerationSHA256 string
	Terminals                                    []hostruntime.TeardownTerminal
}

type ordinaryReader func(context.Context, inventoryWalkKeys) (ordinaryObservation, error)

func (r inventoryReview) verifyOrdinary(ctx context.Context, signed inventoryExport, local inventoryObservation, read ordinaryReader, recheck func() bool) (verifiedInventory, error) {
	if r.witness == nil || read == nil {
		return verifiedInventory{}, errInventoryPreview
	}
	return r.verifyHistory(ctx, signed, local, inventoryWalk{ordinary: func(keys inventoryWalkKeys) (ordinaryObservation, error) { return read(ctx, keys) }}, recheck)
}

func (o ordinaryObservation) matches(v inventoryPreview, receipts []inventoryOwnerEvidence, assignments string) bool {
	if !o.NoPairedHistory || o.QualificationReceiptSHA256 != v.QualificationReceiptSHA256 ||
		o.GenerationSHA256 != v.OldGeneration.SHA256() || len(o.Terminals) != len(v.Owners) || assignments == "" {
		return false
	}
	// No warm manifest may exempt an owner from the witnessed digest.
	for _, t := range o.Terminals {
		if t.ProjectID != "" || t.MachineID != "" || t.NodeID != "" || t.GenerationSHA256 != "" {
			return false
		}
	}
	return pairedTerminalsMatch(v.NodeID, o.GenerationSHA256, receipts, o.Terminals) &&
		pairedAssignmentsMatch(v, nil, o.Terminals, assignments)
}
