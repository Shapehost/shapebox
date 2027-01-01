//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

const ins01OwnerPath = "/root/ins01vm/launch-owner"

// These public comparison pins come from before the parent launched the
// installer. The child never reconstructs an empty slot from occupied bytes.
type ins01SlotPins struct {
	Directory, Lock, Empty, Occupied upgradeJournalStamp
}

func (p ins01SlotPins) expected(s upgradeLaunchScope, trust string) (ownerAttempt, bool) {
	var zero ownerAttempt
	if !validHash(trust) || p.Directory.Ino == 0 || p.Lock.Ino == 0 || p.Empty.Ino == 0 ||
		p.Directory.Dev != p.Lock.Dev || p.Lock.Dev != p.Empty.Dev || p.Occupied.Dev != p.Empty.Dev ||
		p.Directory.Ino == p.Lock.Ino || p.Directory.Ino == p.Empty.Ino || p.Lock.Ino == p.Empty.Ino ||
		p.Occupied.Ino != p.Empty.Ino || p.Empty.Size != 0 || p.Lock.Size != 0 || p.Occupied.Size <= 0 {
		return zero, false
	}
	attempt := ownerAttempt{stamp: p.Occupied, raw: string(s.ownerRecord(trust, p.Directory, p.Lock, p.Empty))}
	return attempt, validHash(attempt.commitment())
}

func (t *ins01LaunchTimeline) slotPins(ctx context.Context, d *ins01LaunchDraft) (ins01SlotPins, error) {
	if t == nil || d == nil || t.draft != d || t.root == nil || t.root.Name() != ins01OwnerPath || !t.holds(ctx) || t.slot.Load() == nil {
		return ins01SlotPins{}, ErrRecoveryRequired
	}
	p := ins01SlotPins{t.pin.dir, t.pin.file, t.pin.empty, t.slot.Load().stamp}
	a, ok := p.expected(d.scope, t.trust)
	if !ok || a != *t.slot.Load() || !t.holds(ctx) {
		return ins01SlotPins{}, ErrRecoveryRequired
	}
	return p, nil
}

type ins01SlotWatch struct {
	root     *os.File
	pins     ins01SlotPins
	expected ownerAttempt
	guard    ins01HeldLock
	relay    ins01Relay
	lost     atomic.Bool
}

func (w *ins01SlotWatch) check(ctx context.Context) error {
	if w == nil {
		return ErrRecoveryRequired
	}
	if w.lost.Load() || w.root == nil || w.root.Name() != ins01OwnerPath || w.guard.pid != w.relay.pid ||
		!w.relay.intact(ctx) || !w.guard.held(ctx) || !w.current() || !w.guard.held(ctx) || !w.relay.intact(ctx) || w.lost.Load() {
		w.lost.Store(true)
		return ErrRecoveryRequired
	}
	return nil
}

func (w *ins01SlotWatch) current() bool {
	dir, ok := ownerDirectoryStamp(w.root)
	if !ok || dir != w.pins.Directory {
		return false
	}
	fd, err := openOwnerFile(w.root, upgradeOwnerLockName, unix.O_PATH)
	if err != nil {
		return false
	}
	file, ok := ownerFileStamp(fd, 0)
	if unix.Close(fd) != nil || !ok || file != w.pins.Lock || file.Dev != w.guard.dev || file.Ino != w.guard.ino {
		return false
	}
	attempt, ok := readOwnerAttempt(w.root, w.expected.raw)
	after, valid := ownerDirectoryStamp(w.root)
	return ok && valid && after == dir && attempt == w.pins.Occupied && attempt == w.expected.stamp && validHash(w.expected.commitment())
}

func (v ins01Start) watch(ctx context.Context, r ins01Relay, root *os.File) (*ins01SlotWatch, error) {
	scope, err := v.Instruction.authority()
	if err != nil || !r.intact(ctx) || root == nil || root.Name() != ins01OwnerPath {
		return nil, ErrRecoveryRequired
	}
	expected, ok := v.Pins.expected(scope, v.Instruction.Trust)
	if !ok {
		return nil, ErrRecoveryRequired
	}
	guard, err := ins01FindLock(ctx, r.pid, v.Pins.Lock, unix.S_IFREG|0600)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	w := &ins01SlotWatch{root: root, pins: v.Pins, expected: expected, guard: guard, relay: r}
	if w.check(ctx) != nil {
		return nil, ErrRecoveryRequired
	}
	return w, nil
}
