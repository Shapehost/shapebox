//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01crash && !ins01rollback && !ins01fleet

package main

import (
	"context"
	"database/sql"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

const (
	ins01LaunchAction       = "peer-reboot-v1"
	ins01LaunchMessage      = "verified installed interruption after swap and synced reboot checkpoint"
	ins01Signal             = 9
	ins01RecoveryChallenges = 0
)

type ins01CrashResult struct{ Checkpoint string }

func (r ins01ParentResult) validRecovery() bool {
	return r.Recovery != nil && ins01ExpectedPin(r.Recovery.Checkpoint) && r.Recovery.Checkpoint != r.Interrupted.Plan && r.Recovery.Checkpoint != r.Interrupted.LastStage
}
func (l *ins01Link) reviewRecovery(ctx context.Context, _ ins01PeerScope, _ serviceinstall.INS01ChildChannels, _ string) error {
	return ctx.Err()
}
func (s *ins01Submitter) runInterrupt(ctx context.Context, in serviceinstall.INS01LaunchInput, approved func(string) bool, _ ins01ParentApproval, _ *ins01GuestGuard, db *sql.DB, schema string) (serviceinstall.INS01Interrupted, *ins01CrashResult, string) {
	v, checkpoint, why := serviceinstall.INS01CheckpointAtSwap(ctx, in, approved, db, schema)
	if why != "" {
		return v, nil, why
	}
	return v, &ins01CrashResult{Checkpoint: checkpoint}, ""
}
func ins01TestRecovery(serviceinstall.INS01Interrupted) *ins01CrashResult {
	return &ins01CrashResult{Checkpoint: ins01Digest([]byte("checkpoint"))}
}
