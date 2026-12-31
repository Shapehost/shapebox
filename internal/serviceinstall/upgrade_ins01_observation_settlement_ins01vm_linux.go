//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"database/sql"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// After the child and challenge transports have ended, the supervisor
// independently locks DATA. Keep its ownership, service, namespace and
// fleet exclusion under Protected through the final readback. Operator
// reopens an independently pinned confirmation on every call.
type ins01SettlementInput struct {
	Data                                *os.File
	Roots                               observationRoots
	Reviewed, Generation, ReceiptSHA256 string
	Health                              rollbackWitnessArchive
	Operator                            func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error)
	DB                                  *sql.DB
	Audit                               audit.RollbackAuditPins
	Protected                           func(context.Context) error
	measured                            runningUpgradeUnits
}

// Only the full candidate restart path counts. A seven-stage swap rollback
// is a supported product outcome but cannot establish this qualification.
func (in ins01SettlementInput) matches(a *ins01LaunchAuthorities, e rollbackWitnessEvidence) bool {
	var r upgradegrant.RollbackReceipt
	var row upgradeIssuerEntry
	c := e.confirmation
	reg := c.Registration
	return len(a.in.rows) == 1 && canonicalUpgradeRecord(a.in.rows[0], &row) &&
		hash([]byte(a.in.rows[0])) == a.report.HeadSHA256 && reg.Binding.AuthorizationSHA256 == hash(row.Authorization) &&
		e.validObservation(a.in.catalog.NodeID, a.report.InstallSHA256) &&
		c.Matches(reg, e.window.invocation) && reg.Certificate == a.in.enrolled && reg.IssuerHeadSHA256 == a.report.HeadSHA256 &&
		reg.Binding.PlanSHA256 == in.Reviewed && e.generation == in.Generation && hash([]byte(e.receipt)) == in.ReceiptSHA256 &&
		canonicalUpgradeRecord(e.receipt, &r) && r.Valid() && len(r.Stages) == 9 && !r.VerifiedAt.After(time.Now()) &&
		r.Evidence.FromManifestSHA256 == a.in.catalog.Initial.ManifestSHA256
}

type ins01SettlementReview struct {
	*ins01Settlement
	in           ins01SettlementInput
	input        installedObservationInput
	data, health upgradeJournalStamp
	evidence     rollbackWitnessEvidence
	journal      *upgradeJournalSnapshot
	units        runningUpgradeUnits
}

func (r *ins01SettlementReview) intact(ctx context.Context) bool {
	in := r.in
	if !r.authority.protected(ctx) || in.Protected(ctx) != nil || !in.Roots.intact() ||
		!ins01SettlementRoots(r.archive.dir, r.pins.dir) {
		return false
	}
	data, err := lockedUpgradeDataStamp(in.Data)
	health, ok := ownerDirectoryStamp(in.Health.dir)
	return err == nil && data == r.data && ok && health == r.health && r.authority.live(ctx)
}

func (r *ins01SettlementReview) observe(ctx context.Context) (rollbackWitnessEvidence, error) {
	if !r.intact(ctx) {
		return rollbackWitnessEvidence{}, ErrRecoveryRequired
	}
	e, err := r.in.Health.load(ctx)
	if err != nil || e != r.evidence || !r.intact(ctx) {
		return rollbackWitnessEvidence{}, ErrRecoveryRequired
	}
	return e, nil
}

func (r *ins01SettlementReview) operator(ctx context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
	if !r.intact(ctx) {
		return upgradegrant.RollbackHeartbeatConfirmation{}, ErrRecoveryRequired
	}
	c, err := r.in.Operator(ctx)
	if err != nil || canonicalRollbackConfirmation(c) != r.evidence.confirmation || !r.intact(ctx) {
		return upgradegrant.RollbackHeartbeatConfirmation{}, ErrRecoveryRequired
	}
	return r.evidence.confirmation, nil
}

func (r *ins01SettlementReview) generation(ctx context.Context, pid int) (hostruntime.GenerationObservation, error) {
	g, err := runningHelperGeneration(ctx, pid)
	if err != nil || !g.RestrictedNetwork || g.SHA256 != r.in.Generation || g.Generation.ResourceEnvelope != nil || !r.intact(ctx) {
		return hostruntime.GenerationObservation{}, ErrRecoveryRequired
	}
	return g, nil
}

// Preserve the exact restored helper and node invocations across the
// proposal, staging and promotion. Always use the installed probe.
func (r *ins01SettlementReview) running(ctx context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
	u, err := observeRunningUpgrade(ctx, p, digest)
	if err != nil || digest != ins01CycleAgent || u.node.invocation != r.evidence.window.invocation ||
		u.helper.MainPID <= 1 || !u.helper.validInvocation() || r.units != (runningUpgradeUnits{}) && u != r.units ||
		INS01RollbackPair && u != r.in.measured || !r.intact(ctx) {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	r.units = u
	return u, nil
}

func (r *ins01SettlementReview) recheck(ctx context.Context) bool {
	var proof upgradeHistoricalProof
	if !r.intact(ctx) || decode([]byte(r.evidence.historical), &proof) != nil || r.units == (runningUpgradeUnits{}) {
		return false
	}
	if _, err := r.operator(ctx); err != nil {
		return false
	}
	if _, err := r.observe(ctx); err != nil {
		return false
	}
	if _, err := r.authority.head(ctx); err != nil {
		return false
	}
	if !rollbackSelectorClear(upgradegrant.ReadRollbackSelector) {
		return false
	}
	journal, err := scanUpgradeJournal(r.in.Data, nil)
	if err != nil || !reflect.DeepEqual(journal, r.journal) {
		return false
	}
	live := runningReportReview{r.running, r.generation}
	got, err := live.compareProcesses(ctx, proof.Installed, proof.Generation.BootID, r.units.process.executable,
		func(g hostruntime.GenerationObservation) bool { return g.SHA256 == r.in.Generation }, nil)
	return err == nil && got == r.in.Generation && r.intact(ctx)
}

func (r *ins01SettlementReview) prepare(ctx context.Context) bool {
	in := r.in
	a := r.authority
	if in.Data == nil || in.Protected == nil || in.Operator == nil || in.DB == nil || len(in.Audit.Checkpoints) == 0 ||
		!validHash(in.Reviewed) || !validHash(in.Generation) || !validHash(in.ReceiptSHA256) ||
		!in.Health.valid() || in.Health.plan != in.Reviewed || in.Health.node != a.in.catalog.NodeID ||
		!a.protected(ctx) || in.Protected(ctx) != nil || !r.original(ctx) {
		return false
	}
	var err error
	var ok bool
	r.data, err = lockedUpgradeDataStamp(in.Data)
	r.health, ok = ownerDirectoryStamp(in.Health.dir)
	if err != nil || !ok || !r.intact(ctx) {
		return false
	}
	dirs := map[[2]uint64]bool{{r.data.Dev, r.data.Ino}: true, {r.health.Dev, r.health.Ino}: true,
		{r.storeDir.dev, r.storeDir.ino}: true, {r.pinDir.dev, r.pinDir.ino}: true}
	if len(dirs) != 4 {
		return false
	}
	r.input = a.in.cloneTrust()
	if a.fill(&r.input) != nil {
		return false
	}
	r.evidence, err = in.Health.load(ctx)
	if err != nil || !in.matches(a, r.evidence) || !r.intact(ctx) {
		return false
	}
	if _, err := r.operator(ctx); err != nil {
		return false
	}
	r.journal, err = scanUpgradeJournal(in.Data, nil)
	dir := "0001-" + in.Reviewed
	if err != nil || len(r.journal.attempts) != 1 || r.journal.attempts[0] != dir {
		return false
	}
	records := r.journal.records[dir]
	return len(records) == 11 && records["receipt.json"] == r.evidence.receipt &&
		hash([]byte(records["plan.json"])) == in.Reviewed && r.intact(ctx)
}

// On every return the authorities have been consumed and both signing
// keys have been cleared. The caller still owns every input descriptor.
// Any refusal, including a lost CAS response, requires private recovery.
func (s *ins01Settlement) settleRollback(parent context.Context, in ins01SettlementInput) (next string, err error) {
	if s == nil || s.authority == nil {
		return "", ErrRecoveryRequired
	}
	a := s.authority
	if !s.used.CompareAndSwap(false, true) {
		return "", a.fail()
	}
	defer func() {
		if a.close() != nil {
			next, err = "", ErrRecoveryRequired
		}
	}()
	if upgradeReviewExpired(parent) || !a.live(parent) || os.Geteuid() != 0 || !INS01EligiblePair ||
		a.in.catalog.Initial.Version != ins01R1 || !ins01SettlementRoots(s.archive.dir, s.pins.dir) {
		return "", ErrRecoveryRequired
	}
	deadline, _ := a.life.Deadline()
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	stop := context.AfterFunc(a.life, cancel)
	defer stop()
	in.Audit.Checkpoints = slices.Clone(in.Audit.Checkpoints)
	r := &ins01SettlementReview{ins01Settlement: s, in: in}
	if !r.prepare(ctx) {
		return "", ErrRecoveryRequired
	}
	files, err := in.Roots.openForms(in.Data, in.Reviewed, false)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	defer func() {
		if files.backups.Close() != nil {
			next, err = "", ErrRecoveryRequired
		}
	}()
	return r.reviewAndPromote(ctx, files)
}
