package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net"
	"os"
	"runtime"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

type upgradeStartWindow struct {
	verified                                        stoppedUpgradeUnits
	publication                                     func(context.Context) (upgradegrant.Publication, int, error)
	exclusive, start, recordStarted, recordVerified func(context.Context) error
	stopped                                         func(context.Context, string, Plan) (stoppedUpgradeUnits, error)
	capture                                         func(context.Context) (nodeHealthAttempt, error)
	await                                           func(context.Context, upgradegrant.Pending, int64) (upgradegrant.HeartbeatAck, error)
	reader                                          nodeHealthReader
	live                                            runningReportReview
}

// Only after stage one, durable admission_reopen_intent and pending publication.
// verified must be the final stopped observation from helper verification.
// The caller retains the original roots and independently excludes service
// changes throughout. The authenticated journal must be from this attempt. await
// must corroborate the first accepted heartbeat independently of agent files.
// Failure here never authorizes retry or automatic rollback.
func runInstalledUpgradeStart(ctx context.Context, roots *upgradeServiceRoots, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp, verified stoppedUpgradeUnits, nodeConfig, nodeCA []byte, certificate [32]byte, authenticated *upgradeJournalSnapshot, exclusive func(context.Context) error, accept func(context.Context) (*net.UnixConn, error), await func(context.Context, upgradegrant.Pending, int64) (upgradegrant.HeartbeatAck, error)) (string, error) {
	if roots == nil || accept == nil || exclusive == nil || !roots.intact() || !rollbackRootMatches(roots.units.pin, TeardownUnitDir) || !rollbackRootMatches(roots.config.pin, configRoot) {
		return "", ErrRecoveryRequired
	}
	pin, err := pinNodeStart(ctx, roots.data, authenticated, proof, plan)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	w := upgradeStartWindow{
		verified: verified, await: await,
		// The startup authority owns the listener. It hands over only the
		// dedicated connection from this attempt and never retries acceptance.
		publication: func(step context.Context) (upgradegrant.Publication, int, error) {
			conn, err := accept(step)
			if conn != nil {
				defer conn.Close()
			}
			if err != nil || conn == nil {
				return upgradegrant.Publication{}, 0, ErrRecoveryRequired
			}
			return upgradegrant.ReceivePublication(step, conn)
		},
		exclusive: func(step context.Context) error {
			if exclusive(step) != nil {
				return ErrRecoveryRequired
			}
			return pin.verify(step)
		},
		recordStarted:  func(step context.Context) error { return pin.record(step, (*os.File).Sync) },
		recordVerified: func(step context.Context) error { return pin.recordVerified(step, (*os.File).Sync) },
		stopped:        observeStoppedUpgrade,
		capture: func(step context.Context) (nodeHealthAttempt, error) {
			return captureNodeHealth(step, roots.data, proof, plan, nodeConfig, nodeCA, certificate)
		},
		start:  func(step context.Context) error { return runSystemctl(step, "start", nodeUnitName) },
		reader: nodeHealthReader{readNodeHealthJournal, nodeHealthUsec},
		live:   runningReportReview{observeRunningUpgrade, runningHelperGeneration},
	}
	generation, err := w.run(ctx, roots, proof, plan, target)
	if pin.close() != nil || err != nil || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	return generation, nil
}

// Observe metadata only outside the agent lock. The identity contents are
// reviewed by capture under the lock. A rename also changes the parent stamp.
func startIdentityStamp(m *upgradeReportMarker) (upgradeJournalStamp, error) {
	defer runtime.KeepAlive(m.state)
	var st unix.Stat_t
	if unix.Fstatat(int(m.state.Fd()), upgradeIdentityName, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != UID || st.Gid != GID || st.Nlink != 1 || st.Size <= 0 || st.Size > 16<<10 {
		return upgradeJournalStamp{}, ErrRecoveryRequired
	}
	return interruptedStamp(st), nil
}

// Only the volatile host memory counters may differ between stopped
// observations. Keep the systemd memory properties and all unit transitions.
func (s stoppedUpgradeUnits) sameStoppedStart(other stoppedUpgradeUnits, expectedTotal uint64) bool {
	for _, raw := range []string{s.meminfo, other.meminfo} {
		if len(raw) > 65536 {
			return false
		}
		if total, err := memoryTotal([]byte(raw)); err != nil || total != expectedTotal {
			return false
		}
	}
	s.meminfo, other.meminfo = "", ""
	return s == other
}

func (w upgradeStartWindow) run(ctx context.Context, roots *upgradeServiceRoots, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp) (string, error) {
	if roots == nil || roots.data == nil || w.exclusive == nil || w.start == nil || w.recordStarted == nil || w.recordVerified == nil || w.stopped == nil || w.capture == nil || w.await == nil || w.publication == nil || w.reader.clock == nil || w.reader.read == nil || w.live.observe == nil || w.live.generation == nil || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || plan.Version != 1 || validateUpgradePlanAuthority(plan.Binding, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil {
		return "", ErrRecoveryRequired
	}
	installed, ok := upgradedPlan(proof.Installed, proof.Manifest)
	digest := plan.Binding.TargetAgentSHA256
	if !ok || installed.Agent.SHA256 != digest || target.Size != plan.Binding.TargetAgentSize || roots.data.Name() != proof.Host.DataDir || roots.stamp.Dev != proof.Host.DataDevice || roots.stamp.Ino != proof.Host.DataInode || !roots.intact() {
		return "", ErrRecoveryRequired
	}
	marker, err := openUpgradeReportMarker(roots.data)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	defer marker.close()
	raw, err := json.Marshal(plan)
	pair, ok := upgradegrant.ParsePending(marker.raw)
	if err != nil || !ok || pair.Plan != hash(raw) || pair.Authorization != plan.Binding.AuthorizationSHA256 {
		return "", ErrRecoveryRequired
	}
	identity, err := startIdentityStamp(marker)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	owned := func(step context.Context) bool {
		return !upgradeReviewExpired(step) && roots.intact() && w.exclusive(step) == nil && roots.intact() && !upgradeReviewExpired(step)
	}
	if !owned(ctx) {
		return "", ErrRecoveryRequired
	}
	first, err := w.stopped(ctx, digest, installed)
	if err != nil || !first.sameStoppedStart(w.verified, proof.Host.MemoryTotalBytes) || !first.validServices(installed, first.process.pid) || !first.process.pinned() || first.process.digest != digest || first.process.executable != target || first.bootID != proof.Generation.BootID || !owned(ctx) {
		return "", ErrRecoveryRequired
	}
	a, err := w.capture(ctx)
	if err != nil || a.plan != pair.Plan || a.bootID != first.bootID || !a.origin.matches(roots.stamp, marker, proof.NodeID) || a.beforeSequence < 0 || a.beforeSequence == math.MaxInt64 || !roots.intact() {
		return "", ErrRecoveryRequired
	}
	clock, last := w.reader.clock, a.from
	w.reader.clock = func() (uint64, error) {
		now, err := clock()
		if err != nil || now < last || a.remaining(now) == 0 {
			return 0, ErrRecoveryRequired
		}
		last = now
		return now, nil
	}
	now, err := w.reader.clock()
	if err != nil {
		return "", ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, a.remaining(now))
	defer cancel()
	valid := func() bool {
		if !owned(ctx) {
			return false
		}
		current, err := openUpgradeReportMarker(roots.data)
		if err != nil {
			return false
		}
		defer current.close()
		_, err = w.reader.clock()
		return err == nil && a.origin.matches(roots.stamp, current, proof.NodeID) && bytes.Equal(marker.raw, current.raw) && roots.intact() && !upgradeReviewExpired(ctx)
	}
	if !valid() {
		return "", ErrRecoveryRequired
	}
	second, err := w.stopped(ctx, digest, installed)
	if err != nil || !second.sameStoppedStart(first, proof.Host.MemoryTotalBytes) || !valid() {
		return "", ErrRecoveryRequired
	}
	lock, err := pinUpgradeAgentLock(marker.state)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	current, err := startIdentityStamp(marker)
	ready := err == nil && current == identity && lock.parent == marker.stateStamp && cleanUpgradeStart(marker.state) && lock.matches(marker.state)
	if lock.close() != nil || !ready || !roots.intact() {
		return "", ErrRecoveryRequired
	}
	// A synchronous start must bracket the invocation. The earlier journal
	// baseline includes time spent inspecting the stopped services.
	dispatch, err := w.reader.clock()
	if err != nil || upgradeReviewExpired(ctx) || w.start(ctx) != nil {
		return "", ErrRecoveryRequired
	}
	returned, err := w.reader.clock()
	if err != nil || !valid() || w.recordStarted(ctx) != nil || !valid() {
		return "", ErrRecoveryRequired
	}
	ack, err := w.await(ctx, pair, a.beforeSequence+1)
	if err != nil || !valid() {
		return "", ErrRecoveryRequired
	}
	// A renamed file can be visible even when the agent fails its final
	// sync. Require the agent's post-sync message independently of CP acceptance.
	published, pid, err := w.publication(ctx)
	if err != nil || pid <= 1 || !published.Valid() || published.Ack != ack || !valid() {
		return "", ErrRecoveryRequired
	}
	observe := w.live.observe
	w.live.observe = func(step context.Context, p Plan, id string) (runningUpgradeUnits, error) {
		if !owned(step) {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		r, err := observe(step, p, id)
		if err != nil || r.node.MainPID != pid || r.nodeProcess.pid != pid || r.node.started < dispatch || r.node.started > returned || !first.sameStartHelper(r) || !owned(step) {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return r, nil
	}
	// Keep the acknowledgement pinned through the last independent ownership check.
	held, err := openNodeHealthFiles(roots.data, ack)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	defer held.close()
	stamp := held.ack.fileStamp
	if stamp.Dev != published.Device || stamp.Ino != published.Inode || int64(stamp.Changed.Sec) != published.ChangedSec || int64(stamp.Changed.Nsec) != published.ChangedNsec || stamp.Size != published.Size {
		return "", ErrRecoveryRequired
	}
	generation, err := a.reviewAcknowledged(ctx, roots.data, ack, proof, plan, target, w.reader, w.live)
	if err != nil || !valid() {
		return "", ErrRecoveryRequired
	}
	// Keep the original acknowledgement pinned across both syncs. A
	// failure after creation leaves an uncertain prefix for recovery.
	unchanged := func() bool {
		end, err := openNodeHealthFiles(roots.data, ack)
		if err != nil {
			return false
		}
		defer end.close()
		_, err = w.reader.clock()
		return err == nil && a.origin.matches(roots.stamp, end.marker, proof.NodeID) &&
			end.ack.fileStamp == held.ack.fileStamp && end.ack.stateStamp == held.ack.stateStamp &&
			bytes.Equal(held.ack.raw, end.ack.raw) && roots.intact() && !upgradeReviewExpired(ctx)
	}
	if !unchanged() || w.recordVerified(ctx) != nil || !valid() || !unchanged() {
		return "", ErrRecoveryRequired
	}
	return generation, nil
}
