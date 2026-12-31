//go:build linux && integration && ins01vm && ins01cycle

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// The staged owner contributes a separate pair of nonce checks. Neither
// a digest nor signing material is carried on this channel.
type ins01StagedNonceKey struct{}

type ins01StagedNonce func(context.Context, byte, [32]byte) bool

// A third, guest-only test responder models an independent owner's
// retained approval. Its signing key lives only during this comparison.
// The same process simulates the roles. There is no production authority.
func (first ins01VMFirst) compareOwner(ctx context.Context, opt *os.File, s upgradeCurrentSource, w upgradeIssuerWitness, row string, issued INS01VMReceipt, next upgradeProposal, in installedObservationInput, a writerIntentApproval, observe func(context.Context) (upgradeGenesisObservation, error)) (why string) {
	owner, fixture := issued.OwnerReview, issued.owner
	expected := a.commitment()
	if fixture == nil || fixture.challenge == nil || fixture.relock == nil || expected.digest == "" ||
		upgradeReviewExpired(ctx) || upgradeReviewExpired(owner) || !first.cycleApproved() {
		return "owner-input"
	}
	var journal *ins01JournalReview
	trial := reviewedINS01Retention(ctx)
	if trial != nil {
		if !issued.RetainIntent || !issued.SpendJournal {
			return "writer-mode"
		}
		channels, dir, stamp, err := trial.open(ctx, first.enrolled.Node, a.journal)
		if err != nil {
			return "writer-open"
		}
		journal = &ins01JournalReview{dir, stamp, channels}
		defer func() {
			if trial.close(why == "") != nil && why == "" {
				why = "writer-close"
			}
		}()
		if trial.input(ctx, first, s.Releases[first.review.R2.Manifest], issued.StageTarget) != nil {
			return "stage-input"
		}
	} else if issued.CompareJournal {
		var err error
		journal, err = openINS01Journal()
		if err != nil {
			return "decision-open"
		}
		defer func() {
			if journal.close() != nil {
				why = "decision-close"
			}
		}()
	}
	key, signing, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "owner-key"
	}
	defer clear(signing)
	path := first.plan.Snapshot.DataDir
	deadline, ok := ctx.Deadline()
	if !ok {
		return "owner-deadline"
	}
	current := func(step context.Context) error {
		if upgradeReviewExpired(step) || upgradeReviewExpired(owner) || !first.cycleApproved() ||
			!time.Now().Before(a.forward) || fixture.pin.occupied.Load() != issued.ReserveIntent || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		readStep, stop := context.WithDeadline(step, deadline)
		defer stop()
		rows, err := issued.Read(readStep)
		if err != nil || len(rows) != 1 || rows[0] != row || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	// Probe the pinned owner file and the installation observer's original
	// DATA descriptor. Both are independent of the comparison's locks.
	contended := func() bool {
		fd, err := openOwnerFile(fixture.root, upgradeOwnerLockName, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
		if err != nil {
			return false
		}
		stamp, ok := ownerFileStamp(fd, 0)
		blocked := ok && stamp == fixture.pin.file && unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) == unix.EWOULDBLOCK
		return unix.Close(fd) == nil && blocked && probeINS01VMData(first.in) == unix.EWOULDBLOCK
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
	if issued.StageTarget {
		nonce := func(step context.Context, role byte, n [32]byte) bool {
			return (role == 'p' || role == 'q') && calls == 2 && probes == 1 &&
				fixture.challenge(step, role, n) && contended() && current(step) == nil
		}
		ctx = context.WithValue(ctx, ins01StagedNonceKey{}, ins01StagedNonce(nonce))
	}
	return fixture.relock(func() string {
		if issued.ReserveIntent {
			q := writerIntentRequest{path, opt, w, s, first.pin.Head, []string{row}, next, a.forward, probe}
			if step := first.reserveINS01Slot(ctx, owner, r, q, signing, issued.BindSource, issued.SpendJournal, journal); step != "" {
				return step
			}
			if calls != 2 || probes != 1 || current(ctx) != nil || !rollbackRootMatches(opt, "/opt") {
				return "reservation-continuity"
			}
			return ""
		}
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

// Test only. The extra operator opt-in is checked in the command fixture
// before issuing a grant. Sign exactly the separately reviewed commitment
// and the original empty owner slot in this disposable installation.
func (first ins01VMFirst) reserveINS01Slot(ctx, owner context.Context, r writerIntentInspection, q writerIntentRequest, key ed25519.PrivateKey, bind, spend bool, journal *ins01JournalReview) string {
	if spend && (!bind || journal == nil) {
		return "reservation-mode"
	}
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key.Public().(ed25519.PublicKey), r.witness.key) {
		return "reservation-key"
	}
	pin, a := r.pin, r.approved
	p := writerIntentPermit{approval: a, key: [32]byte(r.witness.key), slot: intentSlotDigest(pin.dir, pin.file, pin.empty)}
	message := p.message()
	if len(message) == 0 || !bytes.Equal(p.key[:], r.witness.key) {
		return "reservation-approval"
	}
	sig := ed25519.Sign(key, message)
	p.signature = [64]byte(sig)
	bad := p.signature
	bad[0]++
	if res, err := r.reserve(ctx, owner, q, bad[:]); err != ErrRecoveryRequired || res.life != nil || pin.occupied.Load() {
		if res.life != nil {
			res.Close()
		}
		return "reservation-negative"
	}
	res, err := r.reserve(ctx, owner, q, sig)
	if err != nil || res.life == nil {
		return "reservation-refused"
	}
	l := res.life
	want, err := deriveInstalledScope(a.journal, q.next.Plan, q.next.Observation, a.forward, p)
	original := string(want.ownerRecord(a.trust, pin.dir, pin.file, pin.empty))
	stamp, ok := readOwnerAttempt(r.root, original)
	confirmed := err == nil && want == l.scope && original != "" && pin.occupied.Load() && ok &&
		stamp.Dev == pin.empty.Dev && stamp.Ino == pin.empty.Ino && stamp.Size == int64(len(original)) &&
		l.lease.intact() && !l.started && !l.running
	var why string
	if confirmed && bind {
		var decision func(writerIntentTransport, writerJournalSource) string
		if journal != nil {
			decision = func(v writerIntentTransport, source writerJournalSource) string {
				return journal.review(ctx, res, v, stamp, key, spend, source)
			}
		}
		why = first.checkReservedSource(ctx, owner, r, q, res, spend, decision)
	}
	if res.Close() != nil || !confirmed || upgradeReviewExpired(ctx) {
		return "reservation-close"
	}
	if why != "" {
		return why
	}
	if trial := reviewedINS01Retention(ctx); trial != nil {
		if !spend || trial.inspect(ctx, r, q, want) != nil {
			return "writer-recovery"
		}
	}
	// A second supervisor must refuse the occupied file even with fresh
	// in-memory state. The original owner cannot use the permission twice.
	if _, err := pinUpgradeOwner(r.root); err != ErrRecoveryRequired {
		return "reservation-occupied"
	}
	if again, err := r.reserve(ctx, owner, q, sig); err != ErrRecoveryRequired || again.life != nil {
		if again.life != nil {
			again.Close()
		}
		return "reservation-replay"
	}
	after, ok := readOwnerAttempt(r.root, original)
	if !ok || after != stamp || !pin.occupied.Load() || upgradeReviewExpired(ctx) {
		return "reservation-final"
	}
	return ""
}
