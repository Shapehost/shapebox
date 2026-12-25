//go:build integration

package nodeteardown

import (
	"context"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Rehearse preview and confirmation with the independent Linux candidate.
// The ordinary checkpoint covers only the owner outside the snapshot pair.
func jointMixedReview(t *testing.T, ctx context.Context, env Environment, in Input, req ordinaryAssignmentReview, candidate Plan, profile hostruntime.Profile, qualification inventoryQualification, record *ordinaryAssignmentRecord) ordinaryAssignmentEvidence {
	t.Helper()
	var result ordinaryAssignmentEvidence
	blocked, err := buildWithLockedReview(ctx, env, in, func(p *planner, host Host, rebuild func() bool) error {
		if host != candidate.Host || !p.pairedInstallationMatches(candidate, req.original) {
			t.Fatal("mixed review lost original installation")
		}
		file, err := pinInventoryInput(ctx, p.fs, req.installPath, maxConfigFile)
		if err != nil {
			return err
		}
		defer file.close()
		original := p.originalInstallerCheck(ctx, file, req.original)
		refresh := *req.review.revalidation
		req.review.revalidation = &refresh
		stable := func() bool { return file.matches(ctx) }
		if record != nil {
			held, err := pinInventoryInput(ctx, p.fs, record.path, int64(teardownproof.AssignmentRecordBytes))
			if err != nil {
				return err
			}
			defer held.close()
			_, stable, err = record.bind(p, host, file, held, &refresh, false)
			if err != nil {
				return err
			}
		}
		if !stable() || !original() {
			t.Fatal("mixed review inputs changed")
		}
		got, err := p.reviewPairedInventoryLocked(req.signed, req.review, req.local, host, rebuild)
		if err != nil {
			return err
		}
		if !stable() || !original() || !p.pairedInstallationMatches(candidate, req.original) {
			t.Fatal("mixed installation changed")
		}
		// Derive the journal subset separately. The sorted third owner can
		// appear anywhere in the complete terminal list.
		root := p.pairedOutput.root
		owners, err := root.journalEvidence(ctx, profile, req.local.NodeID, qualification, req.receipt)
		if err != nil || len(owners) != 2 || len(req.local.Owners) != 3 {
			t.Fatal("expected exactly two journal owners and one assignment", err)
		}
		journal := []hostruntime.RecoveryOwnerClaim{owners[0].Owner, owners[1].Owner}
		if !pairedAssignmentsMatch(got.preview, journal, p.pairedOutput.terminals, refresh.expected.Successor.AssignmentsSHA256) ||
			pairedAssignmentsMatch(got.preview, journal, p.pairedOutput.terminals, "") {
			t.Fatal("wrong mixed assignment coverage")
		}
		result, err = got.mixedAssignmentEvidence(candidate, req.original)
		return err
	})
	if err != nil || blocked.Applicable || result.commitment == [32]byte{} {
		t.Fatal("mixed comparison failed", err)
	}
	return result
}
