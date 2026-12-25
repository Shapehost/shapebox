//go:build linux

package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"runtime"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

const upgradeIdentityName = "identity.json"
const upgradeAckName = "service-upgrade-ack.json"
const upgradeAckTemp = upgradeAckName + ".tmp"

var errUpgradeAck = errors.New("service upgrade heartbeat acknowledgement requires recovery")

type upgradeAckTarget struct {
	state    *os.File
	uid, gid uint32
}

// firstUpgradeHeartbeat is private to the staged service path. The ordinary
// heartbeat never opts in based on marker presence or environment alone.
func (c *Client) firstUpgradeHeartbeat(ctx context.Context, state *os.File, expected upgradegrant.HeartbeatAck) error {
	if c == nil {
		return errUpgradeAck
	}
	return (upgradeAckTarget{state, 61002, 61002}).run(ctx, c, expected, c.heartbeat)
}

func (d upgradeAckTarget) ready(ctx context.Context, c *Client, ack upgradegrant.HeartbeatAck) bool {
	if ctx == nil || ctx.Err() != nil || d.state == nil || !ack.Valid() ||
		os.Geteuid() != int(d.uid) || os.Getegid() != int(d.gid) {
		return false
	}
	st, err := journalStat(d.state)
	if err != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != d.uid || st.Gid != d.gid || st.Nlink == 0 || !d.absent(revocationFile) {
		return false
	}
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lock == nil || os.Getenv("INVOCATION_ID") != ack.Invocation {
		return false
	}
	root, err := openStateRoot(c.cfg.StateDirectory)
	if err != nil {
		return false
	}
	defer root.Close()
	current, err := journalStat(root)
	if err != nil || current.Dev != st.Dev || current.Ino != st.Ino {
		return false
	}
	held, err := journalStat(c.lock)
	if err != nil || held.Mode != unix.S_IFREG|0600 || held.Nlink != 1 || held.Size != 0 || held.Uid != d.uid || held.Gid != d.gid {
		return false
	}
	lock, err := lstatJournalAt(d.state, "lock")
	// The same inode can remain named after an unlock or downgrade.
	// Observe the original descriptor without trying to reacquire it.
	return err == nil && lock.Dev == held.Dev && lock.Ino == held.Ino &&
		fsidentity.ExclusiveFlockHeld(int(c.lock.Fd()), held.Ino)
}

func (d upgradeAckTarget) validFile(name string, st unix.Stat_t) bool {
	mode := uint32(unix.S_IFREG | 0400)
	if name == upgradeIdentityName {
		mode = unix.S_IFREG | 0600
	}
	return st.Mode == mode && st.Uid == d.uid && st.Gid == d.gid &&
		st.Nlink == 1 && st.Size > 0 && st.Size <= 16<<10
}

func (d upgradeAckTarget) openRecord(name string) (*os.File, unix.Stat_t) {
	stamp, err := lstatJournalAt(d.state, name)
	if err != nil || !d.validFile(name, stamp) {
		return nil, stamp
	}
	dir := int(d.state.Fd())
	fd, err := unix.Openat2(dir, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC | unix.O_NOATIME,
		Resolve: journalResolve | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, stamp
	}
	return os.NewFile(uintptr(fd), name), stamp
}

// Verify both the held descriptor and the directory entry around every
// bounded read. Keep the original marker open across the control-plane call.
func (d upgradeAckTarget) read(name string, f *os.File, stamp unix.Stat_t) ([]byte, bool) {
	matches := func(st unix.Stat_t, err error) bool {
		return err == nil && d.validFile(name, st) && st.Dev == stamp.Dev && st.Ino == stamp.Ino &&
			st.Size == stamp.Size && st.Ctim == stamp.Ctim
	}
	if !matches(journalStat(f)) || !matches(lstatJournalAt(d.state, name)) {
		return nil, false
	}
	raw := make([]byte, stamp.Size)
	_, err := f.ReadAt(raw, 0)
	return raw, err == nil &&
		matches(journalStat(f)) && matches(lstatJournalAt(d.state, name))
}

func (d upgradeAckTarget) absent(name string) bool {
	_, err := lstatJournalAt(d.state, name)
	return errors.Is(err, unix.ENOENT)
}

func (d upgradeAckTarget) run(ctx context.Context, c *Client, expected upgradegrant.HeartbeatAck, send func(context.Context, *upgradeHeartbeat) error) error {
	if !d.ready(ctx, c, expected) || !d.absent(upgradeAckName) || !d.absent(upgradeAckTemp) {
		return errUpgradeAck
	}
	defer runtime.KeepAlive(d.state)
	marker, stamp := d.openRecord(ServiceUpgradePendingFile)
	if marker == nil {
		return errUpgradeAck
	}
	defer marker.Close()
	first, ok := d.read(ServiceUpgradePendingFile, marker, stamp)
	pending, valid := upgradegrant.ParsePending(first)
	if !ok || !valid || pending != expected.Pending || !d.ready(ctx, c, expected) {
		return errUpgradeAck
	}
	// The heartbeat saves the incremented sequence before preflight. Pin that
	// file through publication, even if a replacement has identical bytes.
	var identity *os.File
	var saved unix.Stat_t
	defer func() {
		if identity != nil {
			identity.Close()
		}
	}()
	matchesSaved := func() bool {
		if c == nil {
			return true
		}
		if identity == nil {
			return false
		}
		raw, ok := d.read(upgradeIdentityName, identity, saved)
		defer clear(raw)
		if !ok {
			return false
		}
		c.mu.Lock()
		canonical, err := json.Marshal(c.state)
		c.mu.Unlock()
		defer clear(canonical)
		return err == nil && bytes.Equal(raw, canonical)
	}
	unchanged := func(ctx context.Context) bool {
		current, ok := d.read(ServiceUpgradePendingFile, marker, stamp)
		return ok && bytes.Equal(first, current) && matchesSaved() && d.ready(ctx, c, expected)
	}
	publish := func(ctx context.Context, ack upgradegrant.HeartbeatAck, checkIdentity func() error) error {
		// File and directory sync can block while another request rotates
		// or revokes the identity. Never hold the client mutex across I/O.
		current := func(ctx context.Context) bool {
			return unchanged(ctx) && checkIdentity() == nil
		}
		if ack != expected || checkIdentity == nil || !current(ctx) || !d.absent(upgradeAckName) {
			return errUpgradeAck
		}
		return d.write(ctx, ack, current)
	}
	preflight := func(ctx context.Context) bool {
		if c != nil && identity == nil {
			identity, saved = d.openRecord(upgradeIdentityName)
		}
		return unchanged(ctx) && d.absent(upgradeAckName) && d.absent(upgradeAckTemp)
	}
	return send(ctx, &upgradeHeartbeat{expected: expected, preflight: preflight, publish: publish})
}

// On uncertainty retain the named evidence. A subsequent attempt refuses
// either name, including a partial write or an unconfirmed directory sync.
func (d upgradeAckTarget) write(ctx context.Context, ack upgradegrant.HeartbeatAck, unchanged func(context.Context) bool) error {
	raw, err := json.Marshal(ack)
	if err != nil {
		return errUpgradeAck
	}
	tmp, err := openJournalAt(d.state, upgradeAckTemp, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR, 0400)
	if err != nil {
		return errUpgradeAck
	}
	defer tmp.Close()
	if n, err := tmp.Write(raw); err != nil || n != len(raw) || syncJournal(tmp) != nil {
		return errUpgradeAck
	}
	stamp, err := journalStat(tmp)
	if err != nil {
		return errUpgradeAck
	}
	current, ok := d.read(upgradeAckTemp, tmp, stamp)
	if !ok || !bytes.Equal(current, raw) || !unchanged(ctx) {
		return errUpgradeAck
	}
	dir := int(d.state.Fd())
	if unix.Renameat2(dir, upgradeAckTemp, dir, upgradeAckName, unix.RENAME_NOREPLACE) != nil || syncJournal(d.state) != nil {
		return errUpgradeAck
	}
	// The rename changes ctime. Keep checking against the same open inode.
	final, err := journalStat(tmp)
	if err != nil || final.Dev != stamp.Dev || final.Ino != stamp.Ino {
		return errUpgradeAck
	}
	current, ok = d.read(upgradeAckName, tmp, final)
	if !ok || !bytes.Equal(current, raw) || !d.absent(upgradeAckTemp) || !unchanged(ctx) {
		return errUpgradeAck
	}
	return nil
}
