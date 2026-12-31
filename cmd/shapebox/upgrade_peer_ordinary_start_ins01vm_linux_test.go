//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback && !ins01interrupt

package main

import (
	"context"
	"database/sql"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

const (
	ins01LaunchAction  = "peer-coordinate-v1"
	ins01LaunchMessage = "verified installed upgrade and independent authenticated confirmation"
)

func (s *ins01Submitter) launch(ctx context.Context, in serviceinstall.INS01LaunchInput, p ins01ParentApproval, g *ins01GuestGuard, db *sql.DB, schema string) (ins01ParentResult, string) {
	var zero ins01ParentResult
	w := &ins01QualificationWitness{peer: s, approval: p, guard: g, db: db, schema: schema}
	in.ObserveQualification = w.observe
	result, why := w.forwardLaunch(ctx, in)
	if why != "" {
		return zero, w.reason(why)
	}
	out := result.Terminal
	held, done := s.scope.Load(), s.confirmed.Load()
	if !w.accepted.Load() || !out.Valid() || held == nil || held.Plan != out.Plan || done == nil || !ins01ExpectedPin(done.Confirmed) || done.Confirmed == p.Review ||
		!p.operatorActive(ctx, db) || g.proof(ctx) != nil {
		return zero, "owner-confirmation"
	}
	result.Review = done.Confirmed
	return result, ""
}
