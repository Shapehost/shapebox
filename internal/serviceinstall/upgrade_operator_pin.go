//go:build linux || darwin

package serviceinstall

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

type pinRole string

const (
	confirmationPin pinRole = ""
	witnessPin      pinRole = "witness."
	intentPin       pinRole = "intent."
)

func (role pinRole) valid() bool {
	return role == confirmationPin || role == witnessPin || role == intentPin
}

// Keep the original confirmation format. A copied record from the other
// namespace must fail validation even for the same node and plan.
func (s operatorPinStore) filename() string {
	if s.role == intentPin {
		return s.plan + ".intent.pin"
	}
	if s.role == witnessPin {
		return s.plan + ".health.pin"
	}
	return s.plan + ".pin"
}

func (s operatorPinStore) version() int {
	if s.role == intentPin {
		return 3
	}
	if s.role == witnessPin {
		return 2
	}
	return 1
}

// The custodian provisions and protects this directory independently of
// the operator's confirmation archive. A local file cannot prove that the
// custodian has preserved the directory against deletion or rollback.
type operatorPinStore struct {
	role       pinRole
	dir        *os.File
	node, plan string
	syncFile   func(*os.File) error
}

type storedOperatorPin struct {
	Version            int
	Node, Plan, Digest string
}

const operatorPinLimit = 256

// A duplicate descriptor would share the caller's flock. Reopen the
// directory for each operation, including concurrent calls on one store.
func (s operatorPinStore) lock(ctx context.Context) (*os.File, error) {
	if !s.role.valid() || upgradeReviewExpired(ctx) || s.dir == nil || s.syncFile == nil ||
		!upgradeID.MatchString(s.node) || len(s.plan) != 64 || !validHash(s.plan) {
		return nil, ErrRecoveryRequired
	}
	fd, err := openRetirementEntry(int(s.dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW)
	runtime.KeepAlive(s.dir)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	dir := os.NewFile(uintptr(fd), "operator-pins")
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil || upgradeReviewExpired(ctx) {
		dir.Close()
		return nil, ErrRecoveryRequired
	}
	return dir, nil
}

// An uncertain creation reserves this plan. Recovery can resync and read
// the original pin but may never replace it with a new digest.
func (s operatorPinStore) publish(ctx context.Context, digest string) error {
	if len(digest) != 64 || !validHash(digest) {
		return ErrRecoveryRequired
	}
	dir, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer dir.Close()
	raw, err := json.Marshal(storedOperatorPin{Version: s.version(), Node: s.node, Plan: s.plan, Digest: digest})
	if err != nil || len(raw) > operatorPinLimit {
		return ErrRecoveryRequired
	}
	stamp, err := publishPrivateObservation(ctx, dir, s.filename(), operatorPinLimit, s.syncFile, func(f *os.File) error {
		_, err := f.Write(raw)
		return err
	})
	if err != nil {
		return ErrRecoveryRequired
	}
	got, after, err := s.read(ctx, dir, false)
	if err != nil || got != digest || after != stamp {
		return ErrRecoveryRequired
	}
	return nil
}

func (s operatorPinStore) current(ctx context.Context) (string, error) {
	dir, err := s.lock(ctx)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	digest, stamp, err := s.read(ctx, dir, true)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	// Reopen by name after the last durability callback. Compare the
	// identity as well as the bytes, even on a fresh process.
	got, after, err := s.read(ctx, dir, false)
	if err != nil || got != digest || after != stamp {
		return "", ErrRecoveryRequired
	}
	return got, nil
}

func (s operatorPinStore) read(ctx context.Context, dir *os.File, resync bool) (string, retirementStamp, error) {
	parent, err := retirementOpened(dir, true)
	if err != nil || upgradeReviewExpired(ctx) {
		return "", retirementStamp{}, ErrRecoveryRequired
	}
	var record storedOperatorPin
	stamp, err := readPrivateEntry(dir, parent.dev, s.filename(), false, operatorPinLimit, func(f *os.File, size int64) error {
		raw := make([]byte, size)
		if _, err := io.ReadFull(f, raw); err != nil || !canonicalUpgradeRecord(string(raw), &record) ||
			record.Version != s.version() || record.Node != s.node || record.Plan != s.plan || !validHash(record.Digest) ||
			upgradeReviewExpired(ctx) || resync && (s.syncFile(f) != nil || s.syncFile(dir) != nil) {
			return ErrRecoveryRequired
		}
		return nil
	})
	after, statErr := retirementOpened(dir, true)
	owner, ownerErr := retirementOpened(s.dir, true)
	if err != nil || statErr != nil || ownerErr != nil || parent != after || owner != parent || upgradeReviewExpired(ctx) {
		return "", retirementStamp{}, ErrRecoveryRequired
	}
	return record.Digest, stamp, nil
}
