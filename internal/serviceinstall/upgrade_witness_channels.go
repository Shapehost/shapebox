//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/sha256"
	"os"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The witness receives only public pins for the operator's publication,
// read-only confirmation custody and remote invocation observation channels.
// The supervisor owns the listener and private observation directory.
type witnessChannels struct {
	listener              UpgradeListener
	confirmation, custody UpgradeEndpoint
	enrolled              [32]byte
	operatorCustody       [2][32]byte
	confirmationCustody   [2][32]byte
	invocationObserver    [2][32]byte
	node, plan            string
	dir                   *os.File
}

type confirmationRead = func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error)
type confirmationBinding = func(upgradegrant.RollbackHeartbeatRegistration) (confirmationRead, error)

// Copy public TLS material before invoking owner callbacks. This step
// neither contacts the peers nor opens the custody archive.
func (w witnessChannels) freeze(ctx context.Context) (witnessChannels, [][32]byte, error) {
	var zero witnessChannels
	cfg, err := w.listener.config(upgradegrant.OperatorALPN)
	if err != nil || upgradeReviewExpired(ctx) || w.enrolled == ([32]byte{}) {
		return zero, nil, ErrRecoveryRequired
	}
	reserved := [][32]byte{
		sha256.Sum256(cfg.Certificates[0].Certificate[0]), w.listener.Peer,
		w.operatorCustody[0], w.operatorCustody[1],
		w.confirmationCustody[0], w.confirmationCustody[1],
		w.invocationObserver[0], w.invocationObserver[1],
	}
	pins := map[[32]byte]bool{w.enrolled: true}
	for _, pin := range reserved {
		if pin == ([32]byte{}) || pins[pin] {
			return zero, nil, ErrRecoveryRequired
		}
		pins[pin] = true
	}
	if w.confirmation.Prepare(pins) != nil || w.custody.Prepare(pins) != nil {
		return zero, nil, ErrRecoveryRequired
	}
	reserved = append(reserved, w.custody.Peer, sha256.Sum256(w.custody.Identity.Certificate[0]))
	w.listener.Identity, w.listener.Roots = cfg.Certificates[0], cfg.ClientCAs
	if upgradeReviewExpired(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	return w, reserved, nil
}

// Freeze both clients before shutdown. The restored cgroup and registration
// are known only later, so defer binding the read until independent review.
func (w witnessChannels) prepare(ctx context.Context) (rollbackWitnessArchive, confirmationBinding, error) {
	var zero rollbackWitnessArchive
	w, reserved, err := w.freeze(ctx)
	if err != nil {
		return zero, nil, ErrRecoveryRequired
	}
	client := WitnessPinClient{Node: w.node, Plan: w.plan, Open: w.custody.OpenCustody}
	archive := client.archive(w.dir)
	if !archive.ready(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	bind := func(r upgradegrant.RollbackHeartbeatRegistration) (confirmationRead, error) {
		if r.Certificate != w.enrolled || r.Node != w.node || r.Binding.PlanSHA256 != w.plan {
			return nil, ErrRecoveryRequired
		}
		return w.confirmation.ConfirmationReader(r, reserved...)
	}
	return archive, bind, nil
}
