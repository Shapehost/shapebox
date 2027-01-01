//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package serviceinstall

import (
	"context"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Validate the retained owner commitment, both independent observations,
// and the entire journal against the first clock sample following Wait.
func (t *ins01LaunchTimeline) rollbackTail(pin ins01RollbackReadback, after *upgradeJournalSnapshot, waited time.Time) bool {
	stage, record := t.stage.Load(), t.record.Load()
	if stage == nil || record == nil || stage.failed.Load() || stage.retired.Load() || t.failed.Load() ||
		t.slot.Load() == nil || !validHash(t.slot.Load().commitment()) {
		return false
	}
	d := t.draft
	reg := pin.registration
	observed, err := stage.result()
	if err != nil || !pin.unchanged(ins01InstallerData, d.reviewed, observed.journal, after) ||
		record.Node != d.scope.node || record.Node != reg.Node || record.Plan != d.reviewed ||
		record.Admission != hash(d.scope.admissionTicket(t.trust)) || record.Observation != d.scope.observation ||
		record.Historical != hash([]byte(observed.historical)) || !record.At.Equal(reg.Intent) ||
		reg.Certificate != d.in.enrolled || reg.IssuerHeadSHA256 != d.authorities.report.HeadSHA256 ||
		reg.Binding.FromReceiptSHA256 != d.authorities.report.InstallSHA256 ||
		!waited.Before(d.scope.forward) || waited.After(time.Now()) {
		return false
	}
	records := after.records["0001-"+d.reviewed]
	var receipt upgradegrant.RollbackReceipt
	return records["plan.json"] == d.next.Plan && canonicalUpgradeRecord(records["receipt.json"], &receipt) &&
		ins01RollbackMatches(receipt, reg, observed.times, ins01CycleManifest, ins01LaunchTarget, waited)
}

func ins01RollbackAuditScope(p audit.RollbackAuditPins, actor string) bool {
	return upgradeID.MatchString(actor) && actor == p.Actor && upgradeID.MatchString(p.Session) && actor != p.Session &&
		upgradeID.MatchString(p.Registration) && upgradeID.MatchString(p.Confirmation) && p.Registration != p.Confirmation &&
		p.Installation != ([32]byte{}) && p.FirstKey != ([32]byte{}) && len(p.Checkpoints) != 0
}

// DATA is acquired only after the actual child and both authenticated
// channels have terminated. Service roots follow DATA in the normal lock
// order. Retain the originally measured helper, node and fleet ownership.
func (p *ins01RollbackOwner) settle(ctx context.Context, s *ins01LaunchSession, l *installedLifetime, reserved *ins01Settlement, actor string) (result error) {
	t, m := s.timeline, &s.barrier.rollback
	d := t.draft
	if !s.rollbackReaped(l.waitedAt) || !t.holds(ctx) || l.intact(ctx) != nil || l.scope != d.scope ||
		l.scope.dataDir != ins01InstallerData || reserved.authority != d.authorities || !reserved.original(ctx) {
		return ErrRecoveryRequired
	}
	pin, units := *m.readback.Load(), *m.restored.Load()
	installed := t.stage.Load().evidence.Installed
	if installed.Config.Runtime == nil || installed.Agent.SHA256 != ins01CycleAgent ||
		units.bootID != d.scope.boot || units.process.digest != ins01CycleAgent || !units.process.pinned() ||
		!units.nodeProcess.pinned() || !units.node.validInvocation() || !units.helper.validInvocation() ||
		units.helper.invocation == d.source.helper.invocation || units.node.invocation == d.source.node.invocation {
		return ErrRecoveryRequired
	}
	var worker ins01SettlementWorker
	if worker.acquire(ctx, d.in.state) != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		ok := worker.intact(ctx)
		if worker.hold.close() != nil || !ok {
			result = ErrRecoveryRequired
		}
	}()
	data, err := lockData(ins01InstallerData)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if data.Close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	roots := d.in.roots
	held, err := lockUpgradeServiceRoots(data, roots.units, roots.config, TeardownUnitDir, configRoot)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		ok := held.intact()
		a, b := held.config.held.Close(), held.units.held.Close()
		if !ok || a != nil || b != nil {
			result = ErrRecoveryRequired
		}
	}()
	if held.stamp.Dev != d.scope.data.DataDevice || held.stamp.Ino != d.scope.data.DataInode {
		return ErrRecoveryRequired
	}
	fleet, err := hostruntime.PinFleetHandoff(installed.Config.Runtime.Capacity)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if fleet.Close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	guard := func(step context.Context) error {
		if upgradeReviewExpired(ctx) || upgradeReviewExpired(step) || !s.rollbackReaped(l.waitedAt) ||
			!worker.intact(step) || !t.holds(step) || !held.intact() || !fleet.Intact() || l.intact(step) != nil ||
			!units.process.holdsFleet(step, fleet.HeldBy) || !rollbackSelectorClear(upgradegrant.ReadRollbackSelector) ||
			!s.relay.intact() || !worker.intact(step) || !t.holds(step) || !held.intact() || !fleet.Intact() ||
			upgradeReviewExpired(ctx) || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if guard(ctx) != nil {
		return ErrRecoveryRequired
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || !t.rollbackTail(pin, before, l.waitedAt) || guard(ctx) != nil {
		return ErrRecoveryRequired
	}
	fresh := func(step context.Context) bool {
		if guard(step) != nil {
			return false
		}
		after, err := scanUpgradeJournal(data, nil)
		return err == nil && reflect.DeepEqual(before, after) && t.rollbackTail(pin, after, l.waitedAt) && guard(step) == nil
	}
	reg := pin.registration
	pins, err := p.Audit(ctx, reg)
	if err != nil || !ins01RollbackAuditScope(pins, actor) || !reserved.original(ctx) || !fresh(ctx) {
		return ErrRecoveryRequired
	}
	in := ins01SettlementInput{Data: data, Roots: roots, Reviewed: d.reviewed, Generation: reg.Generation,
		ReceiptSHA256: pin.digest, DB: p.DB, Audit: pins, Protected: guard, measured: units}
	var used, rejected atomic.Bool
	var committed string
	var confirmation upgradegrant.RollbackHeartbeatConfirmation
	err = p.WithReads(ctx, func(step context.Context, reads INS01RollbackReads) (err error) {
		if !used.CompareAndSwap(false, true) || reads.vault == nil || reads.vault.reg != reg || !fresh(step) {
			rejected.Store(true)
			return ErrRecoveryRequired
		}
		release, err := reads.bind(&in)
		if err != nil {
			return ErrRecoveryRequired
		}
		defer func() {
			if release() != nil {
				err = ErrRecoveryRequired
			}
			if err != nil {
				rejected.Store(true)
			}
		}()
		evidence, err := in.Health.load(step)
		if err != nil || !in.matches(reserved.authority, evidence) ||
			evidence.confirmation.Registration != reg || evidence.window.invocation != units.node.invocation ||
			hash([]byte(evidence.historical)) != t.record.Load().Historical || !fresh(step) {
			return ErrRecoveryRequired
		}
		confirmation = evidence.confirmation
		committed, err = reserved.settleRollback(step, in)
		if err != nil || !validHash(committed) || committed == reserved.anchor || !fresh(step) {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil || rejected.Load() || !used.Load() || !reserved.used.Load() ||
		!validHash(committed) || committed == reserved.anchor || !fresh(ctx) {
		return ErrRecoveryRequired
	}
	digest, err := reserved.pins.current(ctx)
	if err != nil || digest != committed || !fresh(ctx) {
		return ErrRecoveryRequired
	}
	stored, _, err := reserved.archive.read(ctx, digest, true)
	if err != nil || stored.digest() != digest || len(stored.Proofs) != 1 ||
		hash([]byte(stored.Proofs[0])) != t.record.Load().Historical || !fresh(ctx) {
		return ErrRecoveryRequired
	}
	if m.comparison.Load().after(ctx, reg, d.source.node, units.node, pin.digest, fresh) != nil {
		return ErrRecoveryRequired
	}
	var receipt upgradegrant.RollbackReceipt
	raw := before.records["0001-"+d.reviewed]["receipt.json"]
	if !canonicalUpgradeRecord(raw, &receipt) || hash([]byte(raw)) != pin.digest ||
		!confirmation.Matches(reg, units.node.invocation) || receipt.VerifiedAt.Before(confirmation.AcceptedAt) || !fresh(ctx) {
		return ErrRecoveryRequired
	}
	p.result = INS01RollbackResult{Plan: d.reviewed, Receipt: pin.digest, Generation: reg.Generation, Inventory: digest,
		Confirmation: confirmation, VerifiedAt: receipt.VerifiedAt}
	return nil
}
