//go:build linux || darwin

package serviceinstall

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The operator owns this directory outside DATA, the observation store
// and the inventory archive. Retain the returned digest independently.
// Only a successful authenticated coordinator wait may call store.
type operatorConfirmationStore struct {
	dir        *os.File
	node, plan string
	syncFile   func(*os.File) error
}

const operatorConfirmationLimit = 16 << 10

type storedOperatorConfirmation struct {
	Version      int
	Confirmation upgradegrant.RollbackHeartbeatConfirmation
}

func (s operatorConfirmationStore) valid() bool {
	return s.dir != nil && s.syncFile != nil && upgradeID.MatchString(s.node) && len(s.plan) == 64 && validHash(s.plan)
}

func (s operatorConfirmationStore) matches(c upgradegrant.RollbackHeartbeatConfirmation) bool {
	r := c.Registration
	return r.Node == s.node && r.Binding.PlanSHA256 == s.plan &&
		c == canonicalRollbackConfirmation(c) && c.Matches(r, c.Invocation) && !c.AcceptedAt.After(time.Now())
}

// Any uncertainty after creation reserves the name. Never issue a pin for
// an uncertain write, even if a subsequent read finds complete bytes.
func (s operatorConfirmationStore) store(ctx context.Context, c upgradegrant.RollbackHeartbeatConfirmation) (string, error) {
	if upgradeReviewExpired(ctx) || !s.valid() || !s.matches(c) || !time.Now().Before(c.Registration.Expires) {
		return "", ErrRecoveryRequired
	}
	raw, err := json.Marshal(storedOperatorConfirmation{Version: 1, Confirmation: c})
	if err != nil || len(raw) > operatorConfirmationLimit {
		return "", ErrRecoveryRequired
	}
	digest := hash(raw)
	stamp, err := publishPrivateObservation(ctx, s.dir, s.plan+".confirmation", operatorConfirmationLimit, s.syncFile, func(f *os.File) error {
		_, err := f.Write(raw)
		return err
	})
	if err != nil {
		return "", ErrRecoveryRequired
	}
	got, after, err := s.read(ctx, digest, false)
	if err != nil || got != c || after != stamp || !time.Now().Before(c.Registration.Expires) || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	return digest, nil
}

// A historical comparison can occur after certificate expiry. The
// confirmation must still show acceptance inside the original window.
func (s operatorConfirmationStore) load(ctx context.Context, digest string) (upgradegrant.RollbackHeartbeatConfirmation, error) {
	c, _, err := s.read(ctx, digest, true)
	return c, err
}

func (s operatorConfirmationStore) read(ctx context.Context, digest string, resync bool) (upgradegrant.RollbackHeartbeatConfirmation, retirementStamp, error) {
	var zero upgradegrant.RollbackHeartbeatConfirmation
	if upgradeReviewExpired(ctx) || !s.valid() || len(digest) != 64 || !validHash(digest) {
		return zero, retirementStamp{}, ErrRecoveryRequired
	}
	parent, err := retirementOpened(s.dir, true)
	if err != nil {
		return zero, retirementStamp{}, ErrRecoveryRequired
	}
	var record storedOperatorConfirmation
	stamp, err := readPrivateEntry(s.dir, parent.dev, s.plan+".confirmation", false, operatorConfirmationLimit, func(f *os.File, size int64) error {
		raw := make([]byte, size)
		if _, err := io.ReadFull(f, raw); err != nil || hash(raw) != digest || upgradeReviewExpired(ctx) ||
			!canonicalUpgradeRecord(string(raw), &record) || record.Version != 1 || !s.matches(record.Confirmation) ||
			resync && (s.syncFile(f) != nil || s.syncFile(s.dir) != nil) {
			return ErrRecoveryRequired
		}
		return nil
	})
	after, statErr := retirementOpened(s.dir, true)
	if err != nil || statErr != nil || parent != after || upgradeReviewExpired(ctx) {
		return zero, retirementStamp{}, ErrRecoveryRequired
	}
	return record.Confirmation, stamp, nil
}

// OperatorConfirmationArchive belongs on the operator host. Publish reserves
// a previously absent pin in an independent store. Current reads that pin
// without using the local file or any value supplied by the installer.
// Bind both callbacks to the same reviewed node and plan before opening
// the installer stream. Never copy this directory to the node.
type OperatorConfirmationArchive struct {
	Directory  *os.File
	Node, Plan string
	Publish    func(context.Context, string) error
	Current    func(context.Context) (string, error)
}

func (a OperatorConfirmationArchive) storeForAttempt() operatorConfirmationStore {
	return operatorConfirmationStore{a.Directory, a.Node, a.Plan, (*os.File).Sync}
}

// Retain is the rollback callback for the authenticated operator client.
// Uncertain publication is terminal, even when the file is readable.
func (a OperatorConfirmationArchive) Retain(ctx context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
	if a.Publish == nil || a.Current == nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	digest, err := a.storeForAttempt().store(ctx, c)
	if err != nil || upgradeReviewExpired(ctx) || a.Publish(ctx, digest) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	got, err := a.Load(ctx)
	if err != nil || got != c || !time.Now().Before(c.Registration.Expires) {
		return ErrRecoveryRequired
	}
	return nil
}

// Load is also used during independent signing and promotion after a restart.
func (a OperatorConfirmationArchive) Load(ctx context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
	var zero upgradegrant.RollbackHeartbeatConfirmation
	if a.Current == nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	pin, err := a.Current(ctx)
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	c, err := a.storeForAttempt().load(ctx, pin)
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	after, err := a.Current(ctx)
	if err != nil || pin != after || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return c, nil
}
