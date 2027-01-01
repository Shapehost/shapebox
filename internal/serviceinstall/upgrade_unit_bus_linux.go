//go:build linux

package serviceinstall

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	upgradeBusSocket = "/run/dbus/system_bus_socket"
	upgradeBusDaemon = "org.freedesktop.DBus"
	upgradeManager   = "org.freedesktop.systemd1"
)

// Private to one installed attempt. The caller retains the connection across
// stops, observations and reloads. Losing it cannot be repaired by reconnecting.
type upgradeSystemBus struct {
	wire net.Conn
	conn *dbus.Conn

	serial sync.Mutex
	local  string
	pinned string
	sender atomic.Value // expected reply sender for the single outstanding call
	failed atomic.Bool
}

func openUpgradeBus(ctx context.Context) (upgradeUnitBus, error) {
	if _, ok := upgradeBusDeadline(ctx); !ok || os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, ErrRecoveryRequired
	}
	before, ok := upgradeSocketStamp()
	if !ok {
		return nil, ErrRecoveryRequired
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "unix", upgradeBusSocket)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	socket, unixOK := raw.(*net.UnixConn)
	after, ok := upgradeSocketStamp()
	if !unixOK || !ok || before != after || !upgradeBusPeer(socket) {
		raw.Close()
		return nil, ErrRecoveryRequired
	}
	return authenticateUpgradeBus(ctx, raw)
}

// The system socket may allow all users to connect. Only root may replace it.
func upgradeSocketStamp() ([3]uint64, bool) {
	var st unix.Stat_t
	for _, path := range []string{"/run", "/run/dbus"} {
		if unix.Lstat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
			return [3]uint64{}, false
		}
	}
	if unix.Lstat(upgradeBusSocket, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != 0 || st.Nlink != 1 {
		return [3]uint64{}, false
	}
	return [3]uint64{uint64(st.Dev), st.Ino, uint64(st.Mode)}, true
}

func upgradeBusPeer(socket *net.UnixConn) bool {
	raw, err := socket.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		flags, e := unix.FcntlInt(fd, unix.F_GETFD, 0)
		cred, peerErr := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		ok = e == nil && flags&unix.FD_CLOEXEC != 0 && peerErr == nil && cred != nil && cred.Uid == 0 && cred.Pid > 0
	})
	return err == nil && ok
}

// NewConn uses the generic transport without Unix FD negotiation. Never
// consult ambient bus addresses, fall back to another auth scheme or use a
// shared connection whose lifetime is outside the attempt.
func authenticateUpgradeBus(ctx context.Context, wire net.Conn) (upgradeUnitBus, error) {
	b := &upgradeSystemBus{wire: wire}
	conn, err := dbus.NewConn(wire, dbus.WithIncomingInterceptor(b.incoming))
	if err != nil {
		wire.Close()
		return nil, ErrRecoveryRequired
	}
	b.conn = conn
	if b.exchange(ctx, func() bool {
		b.sender.Store(upgradeBusDaemon)
		if conn.Auth([]dbus.Auth{dbus.AuthExternal("0")}) != nil || conn.SupportsUnixFDs() || conn.Hello() != nil {
			return false
		}
		b.local = upgradeConnectionName(conn.Names())
		return b.local != ""
	}) != nil {
		conn.Close()
		return nil, ErrRecoveryRequired
	}
	return b, nil
}

func upgradeBusDeadline(ctx context.Context) (time.Time, bool) {
	if ctx == nil || ctx.Err() != nil {
		return time.Time{}, false
	}
	d, ok := ctx.Deadline()
	return d, ok && time.Now().Before(d)
}

func (b *upgradeSystemBus) abort() {
	b.failed.Store(true)
	_ = b.wire.Close()
}

// godbus correlates by reply serial. Independently require the expected
// sender. This connection exports no objects and accepts no method calls.
func (b *upgradeSystemBus) incoming(m *dbus.Message) {
	switch m.Type {
	case dbus.TypeSignal:
		return
	case dbus.TypeMethodReply, dbus.TypeError:
		from, ok := m.Headers[dbus.FieldSender].Value().(string)
		if ok && from != "" && from == b.sender.Load() {
			return
		}
	}
	b.abort()
}

// Auth and Hello have no context and even CallWithContext writes
// synchronously. Interrupt the socket itself on cancellation. Closing only
// the dbus.Conn could wait behind the very write we need to unblock.
func (b *upgradeSystemBus) exchange(ctx context.Context, run func() bool) error {
	d, ok := upgradeBusDeadline(ctx)
	if !ok || !b.serial.TryLock() {
		return ErrRecoveryRequired
	}
	defer b.serial.Unlock()
	if b.failed.Load() || !b.conn.Connected() || b.wire.SetDeadline(d) != nil {
		b.abort()
		return ErrRecoveryRequired
	}
	stop := context.AfterFunc(ctx, b.abort)
	success := run()
	if !stop() || !success || b.failed.Load() || !b.conn.Connected() ||
		b.wire.SetDeadline(time.Time{}) != nil || ctx.Err() != nil || !time.Now().Before(d) {
		b.abort()
		return ErrRecoveryRequired
	}
	return nil
}

// The unique name from Hello can also be present in godbus's
// NameAcquired set. This sender never requests a second name.
func upgradeConnectionName(names []string) string {
	if len(names) == 0 || len(names) > 2 || !upgradeUniqueName(names[0]) || (len(names) == 2 && names[1] != names[0]) {
		return ""
	}
	return names[0]
}

// Restrict this Linux adapter to canonical numeric system-bus unique names.
func upgradeUniqueName(name string) bool {
	if len(name) < 4 || name[0] != ':' {
		return false
	}
	a, b, ok := strings.Cut(name[1:], ".")
	canonical := func(s string) bool {
		n, err := strconv.ParseUint(s, 10, 64)
		return err == nil && strconv.FormatUint(n, 10) == s
	}
	return ok && canonical(a) && canonical(b)
}

func (b *upgradeSystemBus) owner(ctx context.Context) (string, error) {
	var name string
	err := b.exchange(ctx, func() bool {
		b.sender.Store(upgradeBusDaemon)
		get := func(method, arg string) any {
			call := b.conn.BusObject().CallWithContext(ctx, upgradeBusDaemon+"."+method, dbus.FlagNoAutoStart, arg)
			if call.Err != nil || len(call.Body) != 1 {
				return nil
			}
			return call.Body[0]
		}
		name, _ = get("GetNameOwner", upgradeManager).(string)
		if !upgradeUniqueName(name) || name == b.local || b.local == "" || upgradeConnectionName(b.conn.Names()) != b.local {
			return false
		}
		if b.pinned != "" {
			return name == b.pinned
		}
		// The listening socket belongs to the bus, not necessarily PID 1.
		// Verify the manager separately, using its non-reusable unique name.
		if get("GetConnectionUnixUser", name) != uint32(0) ||
			get("GetConnectionUnixProcessID", name) != uint32(1) ||
			get("GetNameOwner", upgradeManager) != name {
			return false
		}
		b.pinned = name
		return true
	})
	if err != nil {
		return "", ErrRecoveryRequired
	}
	return name, nil
}

func (b *upgradeSystemBus) reference(ctx context.Context, owner, unit string, acquire bool) error {
	if !upgradeUniqueName(owner) || unit != nodeUnitName && unit != helperUnitName {
		return ErrRecoveryRequired
	}
	return b.exchange(ctx, func() bool {
		if owner != b.pinned {
			return false
		}
		method := "UnrefUnit"
		if acquire {
			method = "RefUnit"
		}
		b.sender.Store(owner)
		manager := b.conn.Object(owner, "/org/freedesktop/systemd1")
		call := manager.CallWithContext(ctx, upgradeManager+".Manager."+method, dbus.FlagNoAutoStart, unit)
		return call.Err == nil && len(call.Body) == 0
	})
}

func (b *upgradeSystemBus) close() error {
	if !b.serial.TryLock() {
		b.abort()
		return ErrRecoveryRequired
	}
	defer b.serial.Unlock()
	healthy := b.conn.Connected() && !b.failed.Load()
	if b.conn.Close() != nil || !healthy {
		return ErrRecoveryRequired
	}
	return nil
}
