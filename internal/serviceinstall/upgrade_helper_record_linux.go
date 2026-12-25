package serviceinstall

import (
	"context"
	"os"
)

// Only the active writer may advance its own plan-only attempt. The caller
// pins the original services, durable backups and live agent identity.
func recordUpgradeIntent(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	updated, _, err := advanceStoppedJournal(ctx, s, authenticated, proof, plan, 0, check, syncFile)
	return updated, err
}

// The live writer must verify the staged executable, original services
// and agent identity through both syncs before closing admission.
func recordStaged(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	updated, _, err := advanceStoppedJournal(ctx, s, authenticated, proof, plan, 1, check, syncFile)
	return updated, err
}

// The writer must verify the node stays inactive, the original helper
// keeps running and service ownership holds through both syncs.
func recordAdmissionClosed(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	updated, _, err := advanceStoppedJournal(ctx, s, authenticated, proof, plan, 2, check, syncFile)
	return updated, err
}

// The active writer must verify thaw, drain and continued ownership
// after the frozen inventory and through both syncs.
func recordHelperQuiescent(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	updated, _, err := advanceStoppedJournal(ctx, s, authenticated, proof, plan, 3, check, syncFile)
	return updated, err
}

// The caller must verify both stopped services and an empty helper
// cgroup across the append. A stop request alone is insufficient.
func recordHelperStopped(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	updated, _, err := advanceStoppedJournal(ctx, s, authenticated, proof, plan, 4, check, syncFile)
	return updated, err
}

// Keep the verified backups and original live files unchanged until
// the intent and its containing directory have both been synced.
func recordSwapIntent(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	updated, _, err := advanceStoppedJournal(ctx, s, authenticated, proof, plan, 5, check, syncFile)
	return updated, err
}

// Record the swap only after the replacement files are durable and the
// reloaded units have been verified. Recheck both stopped services and
// the exact replacement files across the journal append.
func recordSwapped(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	updated, _, err := advanceStoppedJournal(ctx, s, authenticated, proof, plan, 6, check, syncFile)
	return updated, err
}

// Call only after a successful synchronous start, with the original
// swapped prefix and dispatch deadline. The node stays stopped.
func recordHelperStarted(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	updated, _, err := advanceStoppedJournal(ctx, s, authenticated, proof, plan, 7, check, syncFile)
	return updated, err
}

// Only the active writer can advance helper_started. The caller retains
// service exclusion and rechecks the verified helper within its deadline.
// No failure here removes or retries a possibly durable record.
func recordHelperVerified(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	updated, _, err := advanceStoppedJournal(ctx, s, authenticated, proof, plan, 8, check, syncFile)
	return updated, err
}
