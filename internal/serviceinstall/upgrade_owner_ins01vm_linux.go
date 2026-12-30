//go:build linux && integration && ins01vm && ins01cycle

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// A third, guest-only test responder models an independent owner's
// retained approval. Its signing key lives only during this comparison.
// The same process simulates the roles. There is no production authority.
func (first ins01VMFirst) compareOwner(ctx context.Context, opt *os.File, s upgradeCurrentSource, w upgradeIssuerWitness, row string, issued INS01VMReceipt, next upgradeProposal, in installedObservationInput, a writerIntentApproval, observe func(context.Context) (upgradeGenesisObservation, error)) string {
	owner, fixture := issued.OwnerReview, issued.owner
	expected := a.commitment()
	if fixture == nil || fixture.challenge == nil || fixture.relock == nil || expected.digest == "" ||
		upgradeReviewExpired(ctx) || upgradeReviewExpired(owner) || !first.cycleApproved() {
		return "owner-input"
	}
	key, signing, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "owner-key"
	}
	defer clear(signing)
	path := first.plan.Snapshot.DataDir
	current := func(step context.Context) error {
		if upgradeReviewExpired(step) || upgradeReviewExpired(owner) || !first.cycleApproved() ||
			!time.Now().Before(a.forward) || fixture.pin.occupied.Load() {
			return ErrRecoveryRequired
		}
		rows, err := issued.Read(step)
		if err != nil || len(rows) != 1 || rows[0] != row || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	// Probe both actual locks from independent open file descriptions
	// during each challenge. Neither lock may be obtainable.
	contended := func() bool {
		fd, err := openOwnerFile(fixture.root, upgradeOwnerLockName, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
		if err != nil {
			return false
		}
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if unix.Close(fd) != nil || err != unix.EWOULDBLOCK {
			return false
		}
		data, err := os.Open(path)
		if err != nil {
			return false
		}
		blocked := unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB) == unix.EWOULDBLOCK
		return data.Close() == nil && blocked
	}
	var opened [32]byte
	probes, calls := 0, 0
	witness := writerIntentWitness{key: key, fetch: func(step context.Context, q writerIntentChallenge) (writerIntentCommitment, []byte, error) {
		role := byte('o')
		if calls == 1 {
			role = 'c'
		}
		if calls > 1 || probes != calls || q.previous != opened || !fixture.challenge(step, role, q.nonce) ||
			!contended() || current(step) != nil {
			return writerIntentCommitment{}, nil, ErrRecoveryRequired
		}
		opened = q.nonce
		calls++
		return expected, ed25519.Sign(signing, q.message(expected)), nil
	}}
	r := writerIntentInspection{
		root: fixture.root, pin: fixture.pin, lost: ctx.Done(), check: current,
		witness: witness, expected: expected, approved: a, input: in,
	}
	probe := func(step context.Context) (upgradeGenesisObservation, error) {
		if calls != 1 || probes != 0 || !contended() {
			return upgradeGenesisObservation{}, ErrRecoveryRequired
		}
		probes++
		return observe(step)
	}
	return fixture.relock(func() string {
		if r.compare(ctx, owner, path, opt, w, s, first.pin.Head, []string{row}, next, a.forward, probe) != nil {
			switch {
			case calls == 0:
				return "owner-open"
			case probes == 0:
				return "owner-history"
			case calls == 1:
				return "owner-challenge"
			default:
				return "owner-compare"
			}
		}
		if calls != 2 || probes != 1 || current(ctx) != nil || !rollbackRootMatches(opt, "/opt") {
			return "owner-final"
		}
		// Confirm the original empty slot and the same two identities.
		// This check cannot substitute a fresh pin for the original one.
		final, err := pinUpgradeOwner(fixture.root)
		if err != nil || final.dir != r.pin.dir || final.file != r.pin.file || final.empty != r.pin.empty || r.pin.occupied.Load() {
			return "owner-vacancy"
		}
		return ""
	})
}
