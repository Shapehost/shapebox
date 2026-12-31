//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop && ins01quiesce

package serviceinstall

import (
	"bytes"
	"context"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
)

// INS01SnapshotEnabled requires every stop fixture tag and ins01quiesce.
const INS01SnapshotEnabled = true

// CheckINS01VMThawedReceipt additionally proves that the original helper
// serves a fresh node-account snapshot while admission is closed.
func CheckINS01VMThawedReceipt(ctx context.Context, p Plan, path, pair, completion string, enrolled INS01VMEnrollment, e INS01VMReceipt, review, permit string) string {
	return checkINS01VMStopReceipt(ctx, p, path, pair, completion, enrolled, e, review, permit, (*ins01StopBinding).checkThawedSnapshot)
}

// checkThawedSnapshot is a read-only prerequisite in the original writer,
// after rememberClosed and before the result is published. This cannot
// establish quiescence, publish another record or authorize an operation.
func (x *ins01StopBinding) checkThawedSnapshot(ctx context.Context, t *ins01StagedTarget, b ins01StageBoundary, closed *ins01ClosedAdmission) error {
	if ctx == nil || upgradeReviewExpired(ctx) || x == nil || x.self != x || !x.adopted() ||
		t == nil || x.writer == nil || x.writer.target != t || t.gate.writer != x.writer || t.asset == nil ||
		b.claim == nil || x.claim != b.claim || b.claim.ctx == nil || b.claim.reservation.life == nil ||
		b.files == nil || b.source.data == nil || b.roots == nil || b.roots.data != b.source.data ||
		b.stage == nil || b.stage.data != b.source.data || b.timer == nil || b.timer.clock == nil || b.originals == nil ||
		closed == nil || closed.prefix == nil || closed.prefix.data != b.source.data || !reflect.DeepEqual(b.proof, x.proof) {
		return ErrRecoveryRequired
	}
	g, c, data := &t.gate, b.claim, b.source.data
	m, reader := g.mirror.Load(), g.reader.Load()
	prefix := t.readbackPrefix(m)
	pin, ok := prefix.closed.(*ins01ClosedPin)
	var plan upgradeJournalPlan
	if !ok || pin == nil || pin.binding != x || prefix.stage != "admission_closed" || prefix.journal != closed.prefix.journal ||
		pin.at != closed.at || pin.stopped != closed.stopped || pin.digest != closed.prefix.closedDigest ||
		!bytes.Equal(pin.message, closed.message) || !bytes.Equal(pin.permit, closed.permit) ||
		reader == nil || reader.stage != prefix.stage || reader.owner != c.transport.key || reader.fetch == nil ||
		m == nil || m.files != b.files || !reflect.DeepEqual(t.proof, x.proof) ||
		!canonicalUpgradeRecord(c.transport.review.proposal.Plan, &plan) || !reflect.DeepEqual(plan, b.plan) {
		return ErrRecoveryRequired
	}
	held := func() bool {
		return !upgradeReviewExpired(ctx) && !g.reviewed.Load() && g.reader.Load() == reader && x.writer.result.Load() == nil &&
			g.active(c) && prefix.held(ctx, t, m) && prefix.observed(data, m, x.writer.observer) &&
			b.originals(ctx) && t.asset.intact(ctx) && closed.prefix.verify(data) == nil &&
			c.held() && prefix.held(ctx, t, m) && !b.timer.sample().IsZero() &&
			b.timer.check(ctx, plan.Authorization.Payload.ExpiresAt, x.proof.CertificateExpires) == nil
	}
	if !held() {
		return ErrRecoveryRequired
	}
	// The production workspace guard drains both sides of the probe. Check
	// the original stopped node, thawed hierarchy and helper inside it.
	pid := x.confirmed.process.pid
	probe := func(step context.Context, got int) (localhelper.ProbeResponse, error) {
		var zero localhelper.ProbeResponse
		if step != ctx || got != pid || x.protected(ctx) != nil || !held() {
			return zero, ErrRecoveryRequired
		}
		before := time.Now().UTC()
		reply, err := stoppedHelperProbe(ctx, pid)
		after := time.Now().UTC()
		if err != nil || !ins01ThawedReply(reply, before, after, x.proof.Generation.BootID, data.Name()) ||
			x.protected(ctx) != nil || !held() {
			return zero, ErrRecoveryRequired
		}
		return reply, nil
	}
	_, err := probeStoppedWorkspace(ctx, x.proof.Installed, configRoot+"/smoke-profile.json", pid, probe)
	if err != nil || !held() {
		return ErrRecoveryRequired
	}
	return nil
}

// A blocked or reboot-required snapshot can show liveness only. Require
// exactly the four fields the node-UID child is allowed to return.
func ins01ThawedReply(reply localhelper.ProbeResponse, before, after time.Time, boot, data string) bool {
	s := reply.Snapshot
	return !before.IsZero() && !after.Before(before) && s.PreflightPassed() &&
		validStoppedProbe(reply, before, after, boot, data) &&
		reflect.DeepEqual(s, installer.Snapshot{ObservedAt: s.ObservedAt, BootID: boot, DataDir: data, Status: s.Status})
}
