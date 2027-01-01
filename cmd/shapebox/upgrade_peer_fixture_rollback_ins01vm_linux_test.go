//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

const ins01ForwardInventory = false

type ins01FixtureRuntime = serviceinstall.INS01RollbackRuntimeReport

// The first POST must remain independently verified even if a normal
// subsequent heartbeat has already omitted its one-shot invocation field.
func (q ins01FixtureSnapshot) restored(r upgradegrant.RollbackHeartbeatRegistration, first ins01RestartRow) bool {
	ok, err := first.check(r, nil)
	if !r.Valid() || !ok || err != nil || q.Phase != "after" || q.Install != r.Binding.FromReceiptSHA256 ||
		q.Node != r.Node || q.Certificate != hex.EncodeToString(r.Certificate[:]) || !q.Expires.Equal(r.Expires) ||
		q.Generation != r.Generation || q.Epoch != first.epoch || q.Sequence < r.Sequence || q.Accepted.Before(first.at) ||
		q.Heartbeat.Before(first.heartbeat) || (q.Invocation != "" && q.Invocation != first.invocation) {
		return false
	}
	if q.Sequence == r.Sequence {
		return q.Invocation == first.invocation && q.Heartbeat.Equal(first.heartbeat)
	}
	return q.Invocation == "" && q.Heartbeat.After(first.heartbeat)
}

// Run once immediately before the launcher, and once after successful
// settlement while both reviewed sessions and the guest guard are live.
func (w *ins01RestartWitness) fixtureInventory(ctx context.Context, r *upgradegrant.RollbackHeartbeatRegistration) (json.RawMessage, error) {
	if w == nil || w.peer == nil || w.guard == nil || w.db == nil || w.schema == "" || !ins01HealthActive(ctx) {
		return nil, errINS01Peer
	}
	p, s := w.approval, w.peer
	e := s.enrolled
	if p.Pair != ins01EligibleReview || p.Actor != s.actor || p.Login != s.login || p.Completion != s.completion ||
		p.Node != e.Node || p.Generation != e.Generation || p.Fingerprint != hex.EncodeToString(e.Fingerprint[:]) {
		return nil, errINS01Peer
	}
	q := ins01FixtureSnapshot{Version: 1, Phase: "before", Install: p.Completion}
	generation := p.Generation
	if r == nil {
		if !w.posted.at.IsZero() || s.claimed.Load() || s.custody.Load() != nil {
			return nil, errINS01Peer
		}
	} else {
		h := s.confirmedCustody()
		if !r.Valid() || r.SourceGeneration != p.Generation || h == nil || h.reg != *r || !h.committed.Load() || !s.audited.Load() {
			return nil, errINS01Peer
		}
		q.Phase, generation = "after", r.Generation
	}
	reader := ins01FixtureReader{p, w.guard, w.db, w.schema, s}
	return reader.read(ctx, q.Phase, generation, func(_ context.Context, _ *sql.Tx, sample ins01FixtureSnapshot) bool {
		return r == nil || sample.restored(*r, w.posted)
	})
}

// Preserve independent phase evidence. An inventory predating the fault
// and one after restoration must describe the same installation and node.
func ins01FixturePair(before, after []byte, r upgradegrant.RollbackHeartbeatRegistration) bool {
	var a, b ins01FixtureSnapshot
	return r.Valid() && ins01FixtureDecode(before, 4096, &a) && ins01FixtureDecode(after, 4096, &b) &&
		a.valid() && b.valid() && a.Phase == "before" && b.Phase == "after" &&
		a.Install == r.Binding.FromReceiptSHA256 && b.Install == a.Install && a.Node == r.Node && b.Node == a.Node &&
		a.Head == r.IssuerHeadSHA256 && b.Head == a.Head && a.IssuerKey == b.IssuerKey && a.EntryBytes == b.EntryBytes &&
		a.Authorization == r.Binding.AuthorizationSHA256 && b.Authorization == a.Authorization &&
		a.Certificate == hex.EncodeToString(r.Certificate[:]) && b.Certificate == a.Certificate &&
		a.Expires.Equal(r.Expires) && b.Expires.Equal(a.Expires) && a.Generation == r.SourceGeneration && b.Generation == r.Generation &&
		a.At.Before(r.Intent) && !b.Heartbeat.Before(r.RollbackIntent) && !b.Accepted.Before(r.RollbackIntent) &&
		a.Sequence < r.Sequence && b.Sequence >= r.Sequence && b.Epoch > a.Epoch && a.Qualification != b.Qualification &&
		a.Pool == b.Pool && a.Transition == b.Transition && a.VCPUs == b.VCPUs && a.Memory == b.Memory && a.Disk == b.Disk
}

// The first POST is the independently observed restart. A subsequent
// ordinary heartbeat cannot supply its service invocation or acceptance
// time. The after inventory must also postdate the proven receipt.
func (q ins01FixtureSnapshot) confirmed(r upgradegrant.RollbackHeartbeatRegistration, first ins01RestartRow, c upgradegrant.RollbackHeartbeatConfirmation, verified time.Time) bool {
	return q.valid() && q.restored(r, first) && c.Matches(r, first.invocation) &&
		c.AcceptedAt.Equal(first.heartbeat) && !verified.IsZero() &&
		!verified.Before(first.heartbeat) && !q.At.Before(verified)
}

func ins01CheckedReadings(before, after []byte, out serviceinstall.INS01RollbackResult,
	r upgradegrant.RollbackHeartbeatRegistration, first ins01RestartRow) (*ins01FixtureReadings, error) {
	var b ins01FixtureSnapshot
	report := out.Runtime
	if report.Version != 1 || report.ReceiptSHA256 != out.Receipt || report.PlanSHA256 != out.Plan ||
		report.InventorySHA256 != out.Inventory || report.Source.GenerationSHA256 != r.SourceGeneration ||
		report.Restored.GenerationSHA256 != r.Generation || report.Restored.NodeInvocation != first.invocation ||
		!ins01FixturePair(before, after, r) || !ins01FixtureDecode(after, 4096, &b) ||
		!b.confirmed(r, first, out.Confirmation, out.VerifiedAt) || out.Plan != r.Binding.PlanSHA256 ||
		out.Generation != r.Generation || !ins01ExpectedPin(out.Receipt) || !ins01ExpectedPin(out.Inventory) {
		return nil, errINS01Peer
	}
	return &ins01FixtureReadings{Before: before, After: after, Runtime: report}, nil
}
