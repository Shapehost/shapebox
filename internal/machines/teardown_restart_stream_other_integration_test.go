//go:build integration && !unix

package machines

import (
	"context"
	"database/sql"
	"os/exec"
	"testing"
)

const processInventoryBridge = false

type restartStreams struct{}

func restartWitnessStreams(t *testing.T, _ *exec.Cmd, _ int) *restartStreams {
	t.Skip("restart witness requires Unix descriptor passing")
	return nil
}
func (*restartStreams) started() {}
func (*restartStreams) close()   {}
func (*restartStreams) serve(t *testing.T, _ context.Context, _ func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error), _ func()) {
	t.Fatal("no Unix witness streams")
}
func restartWitnessAuthority(t *testing.T, _ teardownAssignmentAnchor, _ [32]byte, _, _ int, _, _ *sql.DB) teardownAssignmentAuthority {
	t.Fatal("no Unix witness streams")
	return teardownAssignmentAuthority{}
}

func restartExportWitness(t *testing.T, _, _ *sql.DB, _ context.Context, _ teardownReviewScope, _ func(teardownAssignmentAnchor) teardownAssignmentReview) (teardownAssignmentAuthority, teardownExportPins, teardownExportApprover, func(), map[[32]byte]bool) {
	t.Skip("restart witness requires Unix descriptor passing")
	return teardownAssignmentAuthority{}, teardownExportPins{}, nil, nil, nil
}

func restartSnapshotWitness(t *testing.T, _, _ *sql.DB, _ context.Context, _ teardownReviewScope, _ teardownAssignmentAnchor, _ **approvedTeardownExport) (teardownAssignmentAuthority, map[[32]byte]bool) {
	t.Skip("restart witness requires Unix descriptor passing")
	return teardownAssignmentAuthority{}, nil
}

func detachedExportApprovals(t *testing.T, _, _ *sql.DB, _ teardownReviewScope, _ teardownAssignmentAnchor, _ func(teardownAssignmentAnchor) teardownAssignmentReview, _ int) (teardownExportPins, func(), teardownExportApprover) {
	t.Skip("detached approval requires Unix descriptor passing")
	return teardownExportPins{}, nil, nil
}
