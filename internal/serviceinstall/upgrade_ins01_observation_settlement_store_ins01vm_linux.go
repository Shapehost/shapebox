//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// An isolated supervisor retains the original digest and file identities.
// Neither the archive nor a shortened pin log is a source of freshness.
type ins01Settlement struct {
	authority               *ins01LaunchAuthorities
	archive                 inventoryArchive
	pins                    inventoryPins
	anchor                  string
	first, storeDir, pinDir retirementStamp
	used                    atomic.Bool
}

const ins01SettlementRoot = "/root/ins01vm/settlement"

func ins01SettlementRoots(store, pins *os.File) bool {
	for _, dir := range []*os.File{store, pins} {
		if _, ok := ownerDirectoryStamp(dir); !ok || filepath.Dir(dir.Name()) != ins01SettlementRoot {
			return false
		}
	}
	return true
}

// Provision two new, empty, independently guarded directories before
// authorizing the child. The caller retains all descriptors and must close
// the authorities on abandonment, including a failed reservation.
func (a *ins01LaunchAuthorities) reserveSettlement(ctx context.Context, store, pins *os.File) (*ins01Settlement, error) {
	if a == nil {
		return nil, ErrRecoveryRequired
	}
	if os.Geteuid() != 0 || !INS01EligiblePair || a.in.catalog.Initial.Version != ins01R1 ||
		!a.protected(ctx) || !ins01SettlementRoots(store, pins) {
		return nil, a.fail()
	}
	s, err := a.retainInventory(ctx, store, pins)
	if err != nil || !ins01SettlementRoots(store, pins) || !a.protected(ctx) {
		return nil, a.fail()
	}
	return s, nil
}

// Reopen "." to get an independent offset even when the caller has
// already enumerated the directory. Require the exact single-run layout.
func ins01InventoryDir(dir *os.File, names ...string) (retirementStamp, bool) {
	if dir == nil {
		return retirementStamp{}, false
	}
	before, err := retirementOpened(dir, true)
	if err != nil {
		return retirementStamp{}, false
	}
	fd, err := openRetirementEntry(int(dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW)
	runtime.KeepAlive(dir)
	if err != nil {
		return retirementStamp{}, false
	}
	fresh := os.NewFile(uintptr(fd), "inventory")
	got, err := journalNames(fresh, len(names))
	after, statErr := retirementOpened(fresh, true)
	slices.Sort(names)
	return after, fresh.Close() == nil && err == nil && statErr == nil && before == after && slices.Equal(got, names)
}

func (a *ins01LaunchAuthorities) retainInventory(ctx context.Context, store, pins *os.File) (*ins01Settlement, error) {
	before, ok := ins01InventoryDir(store)
	log, other := ins01InventoryDir(pins)
	if !ok || !other || before.dev == log.dev && before.ino == log.ino || !a.refresh(ctx) {
		return nil, ErrRecoveryRequired
	}
	initial := upgradeCurrentReply{Envelope: a.envelope, Proofs: []string{}}
	anchor := initial.digest()
	s := &ins01Settlement{
		authority: a, anchor: anchor, pinDir: log,
		archive: inventoryArchive{dir: store, node: a.in.catalog.NodeID, witness: bytes.Clone(a.inventoryPublic), syncFile: (*os.File).Sync},
		pins:    inventoryPins{dir: pins, anchor: anchor, syncFile: (*os.File).Sync},
	}
	if digest, err := s.archive.store(ctx, initial); err != nil || digest != anchor {
		return nil, ErrRecoveryRequired
	}
	head, stamp, err := s.archive.read(ctx, anchor, true)
	if err != nil || head.Envelope != initial.Envelope || len(head.Proofs) != 0 {
		return nil, ErrRecoveryRequired
	}
	s.first = stamp
	s.storeDir, ok = ins01InventoryDir(store, anchor+".snapshot")
	if !ok || before.dev != s.storeDir.dev || before.ino != s.storeDir.ino || !s.original(ctx) || !a.refresh(ctx) {
		return nil, ErrRecoveryRequired
	}
	return s, nil
}

func (s *ins01Settlement) predecessor(ctx context.Context) (upgradeCurrentReply, error) {
	r, stamp, err := s.archive.read(ctx, s.anchor, true)
	if err != nil || stamp != s.first || r.Envelope != s.authority.envelope || len(r.Proofs) != 0 || r.digest() != s.anchor {
		return upgradeCurrentReply{}, ErrRecoveryRequired
	}
	return r, nil
}

func (s *ins01Settlement) original(ctx context.Context) bool {
	if _, err := s.predecessor(ctx); err != nil {
		return false
	}
	head, err := s.pins.current(ctx)
	d, ok := ins01InventoryDir(s.archive.dir, s.anchor+".snapshot")
	p, other := ins01InventoryDir(s.pins.dir)
	return err == nil && head == s.anchor && ok && other && d == s.storeDir && p == s.pinDir && !upgradeReviewExpired(ctx)
}

// Publication and advancement can have committed even if a reply is
// lost. Leave both snapshots and every pin intact. Never retry either.
func (s *ins01Settlement) promote(ctx context.Context, signer rollbackSnapshotSigner, signed upgradeCurrentReply, check, ready func(context.Context) bool) (string, error) {
	if !s.original(ctx) || !check(ctx) || !s.original(ctx) {
		return "", ErrRecoveryRequired
	}
	digest, err := s.archive.store(ctx, signed)
	if err != nil || digest == s.anchor || digest != signed.digest() {
		return "", ErrRecoveryRequired
	}
	dir, ok := ins01InventoryDir(s.archive.dir, s.anchor+".snapshot", digest+".snapshot")
	_, staged, err := s.archive.read(ctx, digest, true)
	if !ok || err != nil || dir.dev != s.storeDir.dev || dir.ino != s.storeDir.ino {
		return "", ErrRecoveryRequired
	}
	read := func(step context.Context) (upgradeCurrentReply, error) {
		r, stamp, err := s.archive.read(step, digest, true)
		d, ok := ins01InventoryDir(s.archive.dir, s.anchor+".snapshot", digest+".snapshot")
		if err != nil || stamp != staged || !ok || d != dir || !check(step) {
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}
		return r, nil
	}
	var committed retirementStamp
	advance := func(step context.Context, old, next string) error {
		if old != s.anchor || next != digest || !ready(step) {
			return ErrRecoveryRequired
		}
		if _, err := s.predecessor(step); err != nil {
			return ErrRecoveryRequired
		}
		if _, err := read(step); err != nil {
			return ErrRecoveryRequired
		}
		p, ok := ins01InventoryDir(s.pins.dir)
		if !ok || p != s.pinDir || s.pins.advance(step, old, next) != nil {
			return ErrRecoveryRequired
		}
		committed, ok = ins01InventoryDir(s.pins.dir, "0001.pin")
		if !ok || committed.dev != p.dev || committed.ino != p.ino {
			return ErrRecoveryRequired
		}
		return nil
	}
	got, err := signer.promoteRollback(ctx, read, s.pins.current, advance)
	if err != nil || got != digest || !ready(ctx) {
		return "", ErrRecoveryRequired
	}
	if _, err := s.predecessor(ctx); err != nil {
		return "", ErrRecoveryRequired
	}
	current, err := read(ctx)
	if err != nil || current.digest() != digest {
		return "", ErrRecoveryRequired
	}
	head, err := s.pins.current(ctx)
	p, ok := ins01InventoryDir(s.pins.dir, "0001.pin")
	if err != nil || head != digest || !ok || p != committed || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	return digest, nil
}
