//go:build linux || darwin

package serviceinstall

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"

	"golang.org/x/sys/unix"
)

// The custodian protects this pre-provisioned directory against replacement
// and rollback independently of DATA and the observation archive. An anchor
// alone cannot detect removal of a complete suffix. Keep an external pin.
type inventoryPins struct {
	dir      *os.File
	anchor   string
	syncFile func(*os.File) error
}

type inventoryPrefix struct {
	previous, head string
	seen           map[string]bool
	stamps         []retirementStamp
}

func (p inventoryPins) open() (*os.File, error) {
	if p.dir == nil || p.syncFile == nil || !validHash(p.anchor) {
		return nil, ErrRecoveryRequired
	}
	fd, err := openRetirementEntry(int(p.dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW)
	runtime.KeepAlive(p.dir)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	return os.NewFile(uintptr(fd), "inventory"), nil
}

// Use a fresh directory description for every lock, including concurrent
// calls with the same parent. Closing it releases only this operation's lock.
func (p inventoryPins) lock(ctx context.Context) (*os.File, error) {
	if upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	dir, err := p.open()
	if err != nil {
		return nil, err
	}
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		dir.Close()
		return nil, ErrRecoveryRequired
	}
	return dir, nil
}

func (p inventoryPins) scan(ctx context.Context, held *os.File, resync bool) (inventoryPrefix, error) {
	var zero inventoryPrefix
	parent, err := retirementOpened(held, true)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	dir, err := p.open()
	if err != nil {
		return zero, err
	}
	defer dir.Close()
	stamp, err := retirementOpened(dir, true)
	if err != nil || stamp != parent {
		return zero, ErrRecoveryRequired
	}
	names, err := dir.Readdirnames(1025)
	if err != nil && err != io.EOF || len(names) > 1024 {
		return zero, ErrRecoveryRequired
	}
	slices.Sort(names)
	prefix := inventoryPrefix{head: p.anchor, seen: map[string]bool{p.anchor: true}}
	for i, name := range names {
		if name != fmt.Sprintf("%04d.pin", i+1) || upgradeReviewExpired(ctx) {
			return zero, ErrRecoveryRequired
		}
		file, err := readRetirementEntry(dir, parent.dev, name, false, func(f *os.File, size int64) error {
			var row [128]byte
			if size != 128 {
				return ErrRecoveryRequired
			}
			if _, err := io.ReadFull(f, row[:]); err != nil || string(row[:64]) != prefix.head {
				return ErrRecoveryRequired
			}
			next := string(row[64:])
			if !validHash(next) || prefix.seen[next] {
				return ErrRecoveryRequired
			}
			prefix.previous, prefix.head = prefix.head, next
			prefix.seen[next] = true
			if resync && i == len(names)-1 {
				return p.syncFile(f)
			}
			return nil
		})
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		prefix.stamps = append(prefix.stamps, file)
	}
	if resync && len(names) > 0 && p.syncFile(dir) != nil {
		return zero, ErrRecoveryRequired
	}
	final, err := retirementOpened(dir, true)
	if err != nil || final != parent || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	// Directory timestamps do not cover in-place writes to existing
	// rows. Reopen every name after the last durability callback.
	if resync && len(names) > 0 {
		fresh, err := p.scan(ctx, held, false)
		if err != nil || fresh.head != prefix.head || !slices.Equal(fresh.stamps, prefix.stamps) {
			return zero, ErrRecoveryRequired
		}
	}
	return prefix, nil
}

func (p inventoryPins) current(ctx context.Context) (string, error) {
	dir, err := p.lock(ctx)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	prefix, err := p.scan(ctx, dir, true)
	return prefix.head, err
}

// One exclusive append is the compare-and-set. Never truncate or remove an
// uncertain row. A fresh reader must validate and sync it before use.
func (p inventoryPins) advance(ctx context.Context, previous, next string) error {
	if !validHash(previous) || !validHash(next) {
		return ErrRecoveryRequired
	}
	dir, err := p.lock(ctx)
	if err != nil {
		return err
	}
	defer dir.Close()
	before, err := p.scan(ctx, dir, true)
	n := len(before.stamps)
	if err != nil || before.head != previous || n >= 1024 || before.seen[next] {
		return ErrRecoveryRequired
	}
	name := fmt.Sprintf("%04d.pin", n+1)
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrRecoveryRequired
	}
	f := os.NewFile(uintptr(fd), name)
	count, err := f.WriteString(previous + next)
	stamp, statErr := retirementOpened(f, false)
	ok := err == nil && count == 128 && statErr == nil && p.syncFile(f) == nil && p.syncFile(dir) == nil
	if f.Close() != nil || !ok {
		return ErrRecoveryRequired
	}
	after, err := p.scan(ctx, dir, false)
	if err != nil || after.head != next || len(after.stamps) != n+1 || after.stamps[n] != stamp || !slices.Equal(before.stamps, after.stamps[:n]) {
		return ErrRecoveryRequired
	}
	return nil
}
