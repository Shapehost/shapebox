package serviceinstall

import (
	"bytes"
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Independently pin a source release known to implement the controlled
// rollback protocol. Compatibility metadata alone says nothing about it.
// After a completed upgrade the current source can differ from the install.
type modernNodeSource struct {
	manifest, agent string
}

func (s modernNodeSource) matches(pins upgradeHistoryPins, proof upgradeHistoricalProof, plan upgradeJournalPlan) bool {
	if pins.sourceWithoutCompat || !validHash(s.manifest) || !validHash(s.agent) ||
		s.manifest != pins.manifestSHA256 || s.manifest == plan.Binding.ManifestSHA256 ||
		s.agent != proof.Installed.Agent.SHA256 || s.agent != proof.Generation.HelperSHA256 || proof.Compat == nil {
		return false
	}
	// A candidate start can precede its durable record.
	disposition, err := rollbackDisposition(proof, 7)
	return err == nil && disposition == upgradeInspectBackups
}

// Project the stopped writer's request for independent operator review.
// The caller supplies the authenticated current issuer head, startHealthPins,
// and the fresh cgroup inode and expected digest from restored helper review.
// This does not arm a heartbeat, authorize dispatch or prove running health.
func (r *restoredSwap) rollbackRegistration(ctx context.Context, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, pins upgradeStartPins, agent *stoppedAgent, source modernNodeSource, issuer upgradeIssuerHead, inode uint64, generation string, protected func(context.Context) error) (upgradegrant.RollbackHeartbeatRegistration, error) {
	var zero upgradegrant.RollbackHeartbeatRegistration
	if r == nil || r.consumed || r.nodeAttempted || upgradeReviewExpired(ctx) || agent == nil || !agent.intact() ||
		!source.matches(in.pins, proof, plan) || !in.validObservations(proof) ||
		issuer.Count <= len(proof.Consumed) || issuer.Count > 1024 || !validHash(issuer.SHA256) ||
		r.intentAt.Location() != time.UTC || r.intentAt.Before(in.prior[len(in.prior)-1]) || r.intentAt.After(time.Now()) ||
		pins.node != proof.NodeID || pins.nodeCAHash != proof.Installed.NodeCA.SHA256 ||
		pins.serverCAHash != proof.Installed.ServerCA.SHA256 || !pins.expires.Equal(proof.CertificateExpires) ||
		pins.pending.Plan != in.reviewed || pins.pending.Authorization != plan.Binding.AuthorizationSHA256 {
		return zero, ErrRecoveryRequired
	}
	restored := proof.Generation
	if inode == 0 || inode == restored.CgroupInode {
		return zero, ErrRecoveryRequired
	}
	restored.CgroupInode = inode
	if !restored.ValidQualificationGeneration() || restored.SHA256() != generation {
		return zero, ErrRecoveryRequired
	}
	tail, err := in.stackTail(ctx, proof, plan, r.journal, true, protected)
	if err != nil || len(tail.Records) != len(in.prior)+2 || checkUpgradeRollbackIntent(in.settled, tail) != nil {
		return zero, ErrRecoveryRequired
	}
	identity, err := lockedReopenIdentity(ctx, in.stage.data, pins, agent.lock)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer identity.close()
	original := agent.identity
	if identity.fileStamp != original.fileStamp || identity.stateStamp != original.stateStamp || !bytes.Equal(identity.raw, original.raw) {
		return zero, ErrRecoveryRequired
	}
	// ReviewUpgradeIdentity also rejects exhausted sequence counters.
	sequence, cert, expires, ok := nodeclient.ReviewUpgradeIdentity(identity.raw, pins.nodeCA, pins.node, pins.serverURL, pins.serverCAHash)
	if !ok || cert != pins.certificate || !expires.Equal(pins.expires) {
		return zero, ErrRecoveryRequired
	}
	request := upgradegrant.RollbackHeartbeatRegistration{
		Node: proof.NodeID, Certificate: cert, Expires: expires.UTC(), Sequence: sequence + 1,
		Generation: generation, SourceGeneration: plan.Binding.GenerationSHA256,
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: proof.HeadReceiptSHA256, PlanSHA256: in.reviewed, AuthorizationSHA256: plan.Binding.AuthorizationSHA256},
		IssuerHeadSHA256: issuer.SHA256, RollbackIntentSHA256: hash([]byte(tail.Records["rollback_intent.json"])),
		Intent: proof.IntentTime, RollbackIntent: r.intentAt,
	}
	if !request.Valid() || !agent.intact() || !in.stage.intact() || !expires.After(time.Now()) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return request, nil
}
