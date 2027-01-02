//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback && ins01fleet && (!ins01report || ins01interrupt)

package main

import (
	"context"
	"database/sql"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

const ins01ExpectedReport = "unreported"
const ins01ReportOffset = 0

func (w *ins01QualificationWitness) launchForwardFixture(ctx context.Context, in serviceinstall.INS01LaunchInput) (upgradegrant.Terminal, ins01FixtureRuntime, string) {
	return serviceinstall.INS01LaunchFleet(ctx, in)
}

func ins01ForwardOutcomeRow(ctx context.Context, tx *sql.Tx, q ins01FixtureSnapshot, heartbeat time.Time, _ upgradegrant.Terminal) *sql.Row {
	return tx.QueryRowContext(ctx, ins01ForwardOutcomeSQL, q.Node, q.Install, q.Sequence, q.Generation, heartbeat, q.At)
}
