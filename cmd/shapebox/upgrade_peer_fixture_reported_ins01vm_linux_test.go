//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt

package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"net"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

const ins01ExpectedReport = "reported"

// Re-read protected intent when preparing the snapshot and before and
// after the live inspection. Each read is bracketed by two challenges.
const ins01ReportChallenges = 2 * 3

// Open before any child or other peer. The supervisor supplies a dedicated
// unnamed pair. The startup observer and parent remain on their own sockets.
func ins01ReportSocket(ctx context.Context, action string, cp, supervisor unix.Stat_t) (*net.UnixConn, error) {
	if action != ins01LaunchAction {
		return nil, nil
	}
	var stat unix.Stat_t
	if unix.Fstat(5, &stat) != nil || stat.Dev == cp.Dev && stat.Ino == cp.Ino ||
		stat.Dev == supervisor.Dev && stat.Ino == supervisor.Ino {
		return nil, errINS01Peer
	}
	return ins01SupervisorConn(ctx, 5)
}

func ins01ReportBound(o machines.UpgradeReportObservation, pin ins01QualificationPin, first ins01QualificationSample) bool {
	reg := pin.reg
	return o.Valid() && reg.Valid() && o.Head == pin.head && o.Node == reg.Node &&
		o.Fingerprint == hex.EncodeToString(reg.Certificate[:]) && o.Generation == reg.Generation &&
		o.FirstSequence == reg.Sequence && o.Report.Pending() == reg.Pending && o.Report.Outcome == "completed" &&
		first.fresh(pin) && first.accepted.Valid && first.valid.Valid
}

func (w *ins01QualificationWitness) launchForwardFixture(ctx context.Context, in serviceinstall.INS01LaunchInput) (upgradegrant.Terminal, ins01FixtureRuntime, string) {
	if w.peer.link == nil || w.peer.link.report == nil {
		return upgradegrant.Terminal{}, ins01FixtureRuntime{}, "owner-report-channel"
	}
	return serviceinstall.INS01LaunchReporting(ctx, in, w.exchangeReport)
}

func (w *ins01QualificationWitness) exchangeReport(ctx context.Context, arm serviceinstall.INS01ReportArm, inspect serviceinstall.INS01ReportInspection) error {
	pin, first := w.peer.qualification.Load(), w.qualified.Load()
	obs := machines.UpgradeReportObservation(arm)
	if !w.accepted.Load() || !w.peer.claimed.Load() || pin == nil || first == nil || inspect == nil ||
		!ins01ReportBound(obs, *pin, *first) || w.guard.proof(ctx) != nil || !w.approval.operatorActive(ctx, w.db) {
		return errINS01Peer
	}
	ack, err := machines.SendINS01ReportInspection(ctx, w.peer.link.report, obs, func(step context.Context, raw []byte, commit func(context.Context, string, []byte, []byte) error) error {
		digest := ins01Digest(raw)
		return inspect(step, raw, func(locked context.Context, evidence serviceinstall.INS01ReportEvidence) error {
			return commit(locked, digest, evidence.Envelope, evidence.Receipt)
		})
	})
	if err != nil || !ack.Matches(obs.Node, obs.Report) || w.guard.proof(ctx) != nil || !w.approval.operatorActive(ctx, w.db) {
		return errINS01Peer
	}
	return ctx.Err()
}

// One admitted node and one grant in the isolated database. Read the actual
// receipt and the matching audit event on the same snapshot as the inventory.
// The new report must not have undone the old generation's grant void.
const ins01ReportedOutcomeSQL = `SELECT (n.capabilities->'service_upgrade')::text
 FROM nodes n JOIN node_upgrade_outcomes o ON n.id=o.node_id
 WHERE n.id=$1 AND o.install_receipt_sha256=decode($2,'hex') AND o.sequence=1
 AND n.last_sequence=$3 AND n.reported_generation=$4 AND n.upgrade_heartbeat IS NULL
 AND o.void_reason='generation_changed' AND o.voided_at BETWEEN $5 AND n.last_heartbeat_at
 AND o.expired_at IS NULL AND o.reported_at BETWEEN n.last_heartbeat_at AND $6
 AND o.authorization_state='voided' AND o.report_sha256=decode($7,'hex') AND sha256(o.receipt)=o.report_sha256
 AND (SELECT count(*)=1 AND count(*) FILTER (WHERE a.actor_kind='node' AND a.actor_id=n.id AND a.target_id=n.id
 AND a.authn_method='node_mtls' AND a.node_cert_fingerprint=n.cert_fingerprint AND a.outcome='succeeded'
 AND a.details->>'authorization_sha256'=$8 AND a.details->>'receipt_sha256'=$7 AND a.details->>'generation_sha256'=$4
 AND a.details->>'outcome'='completed' AND a.details->>'authorization_state'='voided')=1
 FROM audit_events a WHERE a.action='node.upgrade.reported')`

func ins01ForwardOutcomeRow(ctx context.Context, tx *sql.Tx, q ins01FixtureSnapshot, heartbeat time.Time, out upgradegrant.Terminal) *sql.Row {
	return tx.QueryRowContext(ctx, ins01ReportedOutcomeSQL, q.Node, q.Install, q.Sequence, q.Generation, heartbeat, q.At, out.Receipt, out.Authorization)
}
