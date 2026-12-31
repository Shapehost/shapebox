package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"reflect"
	"time"

	"golang.org/x/sys/unix"
)

// Unlike a comparison challenge this explicit, separately supplied
// signature permits one durable reservation. The independently pinned
// owner identifies the maximum stage, the exact installation and both
// original owner files. It grants no authority to stage or start a binary.
type writerIntentPermit struct {
	approval  writerIntentApproval
	slot      string
	key       [ed25519.PublicKeySize]byte
	signature [ed25519.SignatureSize]byte
}

func intentSlotDigest(directory, file, empty upgradeJournalStamp) string {
	if directory.Dev == 0 || directory.Ino == 0 || file.Dev != directory.Dev || empty.Dev != directory.Dev ||
		file.Ino == 0 || empty.Ino == 0 || file.Ino == empty.Ino || file.Ino == directory.Ino || empty.Ino == directory.Ino ||
		file.Size != 0 || empty.Size != 0 {
		return ""
	}
	b, err := json.Marshal([3]upgradeJournalStamp{directory, file, empty})
	if err != nil {
		return ""
	}
	return hash(b)
}

// Use only the independently retained pins, never the received proposal,
// a party named in the signature or the contents of an occupied slot.
func (p writerIntentPermit) message() []byte {
	c := p.approval.commitment()
	if c.digest == "" || !validHash(p.slot) || p.key == ([ed25519.PublicKeySize]byte{}) {
		return nil
	}
	const domain = "shapebox/upgrade-owner-reservation/v1\x00intent\x00"
	return append([]byte(domain+c.digest+p.slot), p.key[:]...)
}

func (p writerIntentPermit) covers(plan, observation string, forward time.Time, trust string) bool {
	a := p.approval
	msg := p.message()
	return len(msg) > 0 && plan == a.journal && observation == a.observation && a.forward == forward &&
		a.trust == trust && ed25519.Verify(p.key[:], msg, p.signature[:])
}

// Keep the lease until Close, even if the caller loses its own evidence.
// An occupied file can only be reconciled separately. Neither a normal
// child nor a terminal response can be used under this limited scope.
type writerIntentReservation struct{ life *installedLifetime }

func (r writerIntentReservation) Close() error {
	l := r.life
	if l == nil || l.lease == nil || l.scope.intent == (writerIntentPermit{}) {
		return ErrRecoveryRequired
	}
	if l.Close() != nil {
		l.lease.finishLaunch(false)
		return ErrRecoveryRequired
	}
	return l.lease.Close()
}

func (r writerIntentInspection) reserve(ctx, owner context.Context, q writerIntentRequest, signature []byte) (writerIntentReservation, error) {
	var none writerIntentReservation
	e, err := q.prepare(ctx, owner, r)
	if err != nil || len(signature) != ed25519.SignatureSize || len(r.witness.key) != ed25519.PublicKeySize {
		return none, ErrRecoveryRequired
	}
	p := writerIntentPermit{
		approval: r.approved, key: [ed25519.PublicKeySize]byte(r.witness.key), signature: [ed25519.SignatureSize]byte(signature),
		slot: intentSlotDigest(r.pin.dir, r.pin.file, r.pin.empty),
	}
	scope, err := deriveInstalledScope(r.approved.journal, q.next.Plan, q.next.Observation, q.forward, p)
	if err != nil {
		return none, ErrRecoveryRequired
	}
	trusted := func() bool {
		return bytes.Equal(p.key[:], r.witness.key) && r.input.trustDigest(e.Installed.NodeCA.SHA256) == r.approved.trust
	}
	check := func(step context.Context) error {
		if !trusted() || r.check(step) != nil || !trusted() {
			return ErrRecoveryRequired
		}
		return nil
	}
	lease, err := acquireUpgradeOwnerLease(owner, r.root, r.pin, scope, r.lost, check)
	if err != nil {
		return none, ErrRecoveryRequired
	}
	l, err := newInstalledLifetime(owner, scope, lease.grant)
	if err != nil {
		lease.Close()
		return none, ErrRecoveryRequired
	}
	keep, attempted := false, false
	defer func() {
		if !keep {
			closed := l.Close() == nil
			lease.finishLaunch(!attempted && closed)
		}
	}()
	// Never reserve on volatile storage. Preserve the same file identities
	// from the independent permission through the final fsync and readback.
	var fs unix.Statfs_t
	if unix.Fstatfs(int(r.root.Fd()), &fs) != nil || uint32(fs.Type) == unix.TMPFS_MAGIC || uint32(fs.Type) == unix.RAMFS_MAGIC {
		return none, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	intact := func() bool {
		return !upgradeReviewExpired(ctx) && !upgradeReviewExpired(l.forward) && lease.intact() && trusted()
	}
	if !intact() {
		return none, ErrRecoveryRequired
	}
	data, err := lockData(q.path)
	if err != nil {
		return none, ErrRecoveryRequired
	}
	// All diagnostics must succeed before the only write. The original
	// signed permit and the owner lease are both necessary here.
	files, err := r.verifyLocked(ctx, owner, data, q, e, intact)
	if err != nil || !intact() {
		data.Close()
		return none, ErrRecoveryRequired
	}
	attempted = true
	if l.reserveLaunch(p.approval.trust) != nil || !intact() {
		data.Close()
		return none, ErrRecoveryRequired
	}
	final, err := r.files(ctx, data, q.opt, q.catalog, e)
	if data.Close() != nil || err != nil || !reflect.DeepEqual(files, final) || !intact() {
		return none, ErrRecoveryRequired
	}
	keep = true
	return writerIntentReservation{life: l}, nil
}
