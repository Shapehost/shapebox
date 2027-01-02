//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt && !ins01retire

package main

import (
	"context"
	"net"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

const (
	ins01RetireChallenges = 0
	ins01ReportOffset     = 1
	ins01ReportedTimeSQL  = "o.reported_at BETWEEN n.last_heartbeat_at AND $6"
)

func ins01ReadbackSocket(context.Context, unix.Stat_t, unix.Stat_t, unix.Stat_t) (*net.UnixConn, error) {
	return nil, nil
}

func (w *ins01QualificationWitness) launchForwardFixture(ctx context.Context, in serviceinstall.INS01LaunchInput) (upgradegrant.Terminal, ins01FixtureRuntime, string) {
	if w.peer.link == nil || w.peer.link.report == nil || w.peer.link.readback != nil {
		return upgradegrant.Terminal{}, ins01FixtureRuntime{}, "owner-report-channel"
	}
	return serviceinstall.INS01LaunchReporting(ctx, in, w.exchangeReport)
}
