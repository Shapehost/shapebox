//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback && ins01fleet

package main

import (
	"context"
	"database/sql"
	"encoding/hex"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

const ins01ForwardInventory = true

type ins01FixtureRuntime = serviceinstall.INS01ForwardRuntimeReport

type ins01ParentResult struct {
	Terminal upgradegrant.Terminal
	Review   string
	fixture  *ins01FixtureReadings
}

// The isolated control plane confirms the target heartbeat and voids the
// source grant. It has no installed report inspector. Check that boundary
// on the same read-only snapshot as the target fleet inventory. Fail on
// any settlement evidence instead of misreporting it as unreported.
const ins01ForwardOutcomeSQL = `SELECT COALESCE((n.capabilities->'service_upgrade')::text,'')
 FROM nodes n JOIN node_upgrade_outcomes o ON n.id=o.node_id
 WHERE n.id=$1 AND o.install_receipt_sha256=decode($2,'hex') AND o.sequence=1
 AND n.last_sequence=$3 AND n.reported_generation=$4 AND n.upgrade_heartbeat IS NULL
 AND o.void_reason='generation_changed' AND o.voided_at BETWEEN $5 AND $6
 AND o.expired_at IS NULL AND o.reported_at IS NULL AND o.receipt IS NULL
 AND o.report_sha256 IS NULL AND o.authorization_state IS NULL
 AND NOT EXISTS(SELECT FROM audit_events a WHERE a.action='node.upgrade.reported'
 AND (a.actor_id=n.id OR a.target_id=n.id))`

// A terminal marker on disk can coexist with the original pending
// heartbeat. Neither an advertisement nor its absence proves settlement.
func ins01ForwardCapability(raw []byte, terminal upgradegrant.Terminal, first bool) string {
	if !terminal.Valid() || len(raw) > 16<<10 {
		return ""
	}
	if p, ok := upgradegrant.ParsePending(raw); ok && p == terminal.Pending() {
		return "pending"
	}
	if !first {
		if len(raw) == 0 {
			return "absent"
		}
		if t, ok := upgradegrant.ParseTerminal(raw); ok && t == terminal {
			return "terminal"
		}
	}
	return ""
}

func (w *ins01QualificationWitness) forwardLaunch(ctx context.Context, in serviceinstall.INS01LaunchInput) (ins01ParentResult, string) {
	var zero ins01ParentResult
	if w == nil || w.peer == nil || !ins01HealthActive(ctx) || w.accepted.Load() || w.used.Load() ||
		w.qualified.Load() != nil || w.peer.claimed.Load() || w.peer.qualification.Load() != nil {
		return zero, "owner-inventory-input"
	}
	p, s := w.approval, w.peer
	e := s.enrolled
	if p.Pair != ins01EligibleReview || p.Actor != s.actor || p.Login != s.login || s.completion != "" ||
		p.Completion != in.Completion || p.Node != e.Node || p.Generation != e.Generation || p.Fingerprint != hex.EncodeToString(e.Fingerprint[:]) {
		return zero, "owner-inventory-input"
	}
	reader := ins01FixtureReader{p, w.guard, w.db, w.schema, s}
	before, err := reader.read(ctx, "before", p.Generation, func(_ context.Context, _ *sql.Tx, q ins01FixtureSnapshot) bool {
		return !w.used.Load() && !s.claimed.Load() && q.Phase == "before"
	})
	if err != nil {
		return zero, "owner-inventory-before"
	}
	out, runtime, why := w.launchForwardFixture(ctx, in)
	if why != "" {
		return zero, why
	}
	pin, first := s.qualification.Load(), w.qualified.Load()
	if !w.accepted.Load() || pin == nil || first == nil || !out.Valid() || out.Pending() != pin.reg.Pending || !pin.reg.Valid() {
		return zero, "owner-inventory-confirmation"
	}
	var status string
	after, err := reader.read(ctx, "after", pin.reg.Generation, func(step context.Context, tx *sql.Tx, q ins01FixtureSnapshot) bool {
		if ins01ReportOffset != 0 && (q.Sequence <= pin.reg.Sequence || q.Sequence-pin.reg.Sequence != ins01ReportOffset) {
			return false
		}
		var advertised string
		if err := ins01ForwardOutcomeRow(step, tx, q, first.heartbeat, out).Scan(&advertised); err != nil {
			return false
		}
		status = ins01ForwardCapability([]byte(advertised), out, q.Sequence == pin.reg.Sequence)
		return status != ""
	})
	if err != nil {
		return zero, "owner-inventory-after"
	}
	readings := &ins01FixtureReadings{Before: before, After: after, Runtime: runtime, Forward: &ins01FixtureOutcome{Capability: status, Report: ins01ExpectedReport}}
	if !readings.forwardBoundStatus(*pin, *first, out, ins01ExpectedReport) || !ins01HealthActive(ctx) {
		return zero, "owner-inventory-pair"
	}
	return ins01ParentResult{Terminal: out, fixture: readings}, ""
}
