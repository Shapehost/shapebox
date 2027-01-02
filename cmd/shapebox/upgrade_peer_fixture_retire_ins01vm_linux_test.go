//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && ins01retire && !ins01rollback && !ins01interrupt

package main

import (
	"context"
	"net"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Two more protected intent reads bracket retirement. The original report
// must predate the authenticated retry visible on the final snapshot.
const (
	ins01RetireChallenges = 2 * 2
	ins01ReportOffset     = 2
	ins01ReportedTimeSQL  = "o.reported_at > o.voided_at AND o.reported_at < n.last_heartbeat_at AND n.last_heartbeat_at <= $6"
)

func ins01ReadbackSocket(ctx context.Context, cp, supervisor, report unix.Stat_t) (*net.UnixConn, error) {
	var stat unix.Stat_t
	if unix.Fstat(6, &stat) != nil || stat.Dev == cp.Dev && stat.Ino == cp.Ino ||
		stat.Dev == supervisor.Dev && stat.Ino == supervisor.Ino || stat.Dev == report.Dev && stat.Ino == report.Ino {
		return nil, errINS01Peer
	}
	return ins01SupervisorConn(ctx, 6)
}

func (w *ins01QualificationWitness) launchForwardFixture(ctx context.Context, in serviceinstall.INS01LaunchInput) (upgradegrant.Terminal, ins01FixtureRuntime, string) {
	if w.peer.link == nil || w.peer.link.report == nil || w.peer.link.readback == nil || w.peer.link.report == w.peer.link.readback {
		return upgradegrant.Terminal{}, ins01FixtureRuntime{}, "owner-report-channel"
	}
	return serviceinstall.INS01LaunchRetiring(ctx, in, w.exchangeReport, w.retirementAck)
}

func (w *ins01QualificationWitness) retirementAck(ctx context.Context, arm serviceinstall.INS01ReportArm) (upgradegrant.SettlementAck, error) {
	obs := machines.UpgradeReportObservation(arm)
	if !w.reportPermitted(ctx, obs) {
		return upgradegrant.SettlementAck{}, errINS01Peer
	}
	ack, err := machines.ReadINS01Settlement(ctx, w.peer.link.readback, obs)
	if err != nil || !ack.Matches(obs.Node, obs.Report) || !w.reportPermitted(ctx, obs) {
		return upgradegrant.SettlementAck{}, errINS01Peer
	}
	return ack, ctx.Err()
}
