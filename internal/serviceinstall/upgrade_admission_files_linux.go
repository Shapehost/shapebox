package serviceinstall

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Reject incomplete staging while the original node can still serve.
// The caller holds DATA and both service locks through the stop.
func (h *freezeHandoff) checkStaged(ctx context.Context, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, helper upgradeHelperProcess, roots *upgradeServiceRoots, authenticated *upgradeJournalSnapshot) error {
	if h == nil || in.support != h.input.support || !in.support.allows(in.pins, proof.upgradePlanEvidence, plan) || roots == nil || upgradeReviewExpired(ctx) || !roots.intact() || !in.stage.intact() || in.stage.data != roots.data ||
		!rollbackRootMatches(roots.units.pin, TeardownUnitDir) || !rollbackRootMatches(roots.config.pin, configRoot) || !rollbackRootMatches(h.opt, "/opt") ||
		(len(in.prior) != 1 && len(in.prior) != 2) || !in.validObservations(proof) || in.pins.manifestSHA256 == plan.Binding.ManifestSHA256 ||
		!helper.pinned() || helper.digest != proof.Installed.Agent.SHA256 || helper.digest != proof.Generation.HelperSHA256 ||
		h.certificate == [32]byte{} || len(h.nodeCA) > nodepki.MaxPEMBytes || hash(h.nodeCA) != proof.Installed.NodeCA.SHA256 {
		return ErrRecoveryRequired
	}
	dir, _, err := nextStartRecord(roots.data, authenticated, proof, plan, len(in.prior))
	if err != nil {
		return ErrRecoveryRequired
	}
	records := authenticated.records[dir]
	files := upgradeFormFiles{backups: in.backups, units: roots.units.pin, config: roots.config.pin, forwarding: proof.Installed.Forwarding != nil}
	forms, err := files.scan(ctx)
	if err != nil {
		return ErrRecoveryRequired
	}
	if _, err := compareUpgradeFileRecords(proof, records, in.initial, forms.files[0], forms.files[1], false); err != nil {
		return ErrRecoveryRequired
	}
	releases := interruptedReleases{opt: h.opt}
	pinned, err := releases.scanRecords(ctx, helper.digest, dir[5:], records, true)
	if err != nil || pinned.targetPresent != (len(in.prior) == 2) || pinned.installed[1] != helper.executable || pinned.target[1] != h.target {
		return ErrRecoveryRequired
	}
	if h.checkLiveIdentity(ctx, roots, proof, plan) != nil {
		return ErrRecoveryRequired
	}
	if _, _, err := files.confirm(ctx, forms); err != nil {
		return ErrRecoveryRequired
	}
	live, err := releases.scanRecords(ctx, helper.digest, dir[5:], records, false)
	if err != nil || live != pinned || !roots.intact() || !in.stage.intact() || !plan.Authorization.Payload.ExpiresAt.After(time.Now()) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

func (h *freezeHandoff) checkLiveIdentity(ctx context.Context, roots *upgradeServiceRoots, proof upgradeHistoricalProof, plan upgradeJournalPlan) error {
	if !h.input.pins.sourceWithoutCompat && !rollbackSelectorClear(upgradegrant.ReadRollbackSelector) {
		return ErrRecoveryRequired
	}
	pins, err := startHealthPins(ctx, roots.data, proof, plan, h.nodeConfig, h.nodeCA, h.certificate)
	if err != nil || !pins.pending.Valid() {
		return ErrRecoveryRequired
	}
	// The running agent owns its lock and may advance its sequence.
	// Review the certificate here and repeat under lock after the stop.
	identity, err := openUpgradeAgentRecord(roots.data, upgradeIdentityName)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer identity.close()
	_, cert, expires, ok := nodeclient.ReviewUpgradeIdentity(identity.raw, pins.nodeCA, pins.node, pins.serverURL, pins.serverCAHash)
	if !ok || !expires.After(time.Now()) || cert != pins.certificate || !expires.Equal(pins.expires) || !cleanUpgradeStart(identity.state) || !upgradeAgentRecordAbsent(identity.state, upgradeReportMarkerName) {
		return ErrRecoveryRequired
	}
	return nil
}
