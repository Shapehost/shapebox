//go:build linux

package serviceinstall

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

const upgradeTestOwner = ":1.19"

type upgradeBusStep struct {
	method, arg string
	reply       any
	sender      string
}

func upgradeOwnerSteps() []upgradeBusStep {
	return []upgradeBusStep{
		{"GetNameOwner", upgradeManager, upgradeTestOwner, ""},
		{"GetConnectionUnixUser", upgradeTestOwner, uint32(0), ""},
		{"GetConnectionUnixProcessID", upgradeTestOwner, uint32(1), ""},
		{"GetNameOwner", upgradeManager, upgradeTestOwner, ""},
	}
}

// A local stream only. No broker, systemd access, root or inherited sockets.
func serveUpgradeBus(peer net.Conn, steps []upgradeBusStep) error {
	r := bufio.NewReader(peer)
	for _, h := range [][2]string{
		{"\x00AUTH\r\n", "REJECTED DBUS_COOKIE_SHA1 EXTERNAL ANONYMOUS\r\n"},
		{"AUTH EXTERNAL\r\n", "OK 1234567890abcdef1234567890abcdef\r\n"},
		{"BEGIN\r\n", ""},
	} {
		line, err := r.ReadString('\n')
		if err != nil || line != h[0] {
			return errors.New("unexpected authentication or FD negotiation")
		}
		if h[1] != "" {
			if _, err := io.WriteString(peer, h[1]); err != nil {
				return err
			}
		}
	}
	const client = ":1.25"
	for i, step := range append([]upgradeBusStep{{"Hello", "", client, ""}}, steps...) {
		m, err := dbus.DecodeMessage(r)
		if err != nil {
			return err
		}
		dest, iface, path := upgradeBusDaemon, upgradeBusDaemon, dbus.ObjectPath("/org/freedesktop/DBus")
		if step.method == "RefUnit" || step.method == "UnrefUnit" {
			dest, iface, path = upgradeTestOwner, upgradeManager+".Manager", "/org/freedesktop/systemd1"
		}
		if m.Type != dbus.TypeMethodCall || m.Serial() == 0 ||
			m.Headers[dbus.FieldDestination].Value() != dest || m.Headers[dbus.FieldInterface].Value() != iface ||
			m.Headers[dbus.FieldPath].Value() != path || m.Headers[dbus.FieldMember].Value() != step.method ||
			i == 0 && (m.Flags != 0 || len(m.Body) != 0) ||
			i > 0 && (m.Flags != dbus.FlagNoAutoStart || len(m.Body) != 1 || m.Body[0] != step.arg) {
			return errors.New("unexpected system bus call")
		}
		from := dest
		if step.sender != "" {
			from = step.sender
		}
		resp := dbus.Message{Type: dbus.TypeMethodReply, Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldReplySerial: dbus.MakeVariant(m.Serial()),
			dbus.FieldSender:      dbus.MakeVariant(from),
			dbus.FieldDestination: dbus.MakeVariant(client),
		}}
		if step.reply != nil {
			resp.Body = []any{step.reply}
			resp.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(step.reply))
		}
		var encoded bytes.Buffer
		if err := resp.EncodeTo(&encoded, binary.LittleEndian); err != nil {
			return err
		}
		// EncodeTo leaves the server's own serial unset.
		binary.LittleEndian.PutUint32(encoded.Bytes()[8:12], uint32(i*2+1))
		if _, err = encoded.WriteTo(peer); err != nil {
			return err
		}
		// The broker also reports the new unique name in a NameAcquired
		// signal. It can arrive on either side of the return from Hello.
		if i == 0 {
			signal := dbus.Message{Type: dbus.TypeSignal, Headers: map[dbus.HeaderField]dbus.Variant{
				dbus.FieldSender:      dbus.MakeVariant(upgradeBusDaemon),
				dbus.FieldDestination: dbus.MakeVariant(client),
				dbus.FieldPath:        dbus.MakeVariant(dbus.ObjectPath("/org/freedesktop/DBus")),
				dbus.FieldInterface:   dbus.MakeVariant(upgradeBusDaemon),
				dbus.FieldMember:      dbus.MakeVariant("NameAcquired"),
				dbus.FieldSignature:   dbus.MakeVariant(dbus.SignatureOf(client)),
			}, Body: []any{client}}
			encoded.Reset()
			if err := signal.EncodeTo(&encoded, binary.LittleEndian); err != nil {
				return err
			}
			binary.LittleEndian.PutUint32(encoded.Bytes()[8:12], 2)
			if _, err := encoded.WriteTo(peer); err != nil {
				return err
			}
		}
	}
	return nil
}

type watchedBusWrite struct {
	net.Conn
	arm     atomic.Bool
	started chan struct{}
}

func (w *watchedBusWrite) Write(p []byte) (int, error) {
	if w.arm.CompareAndSwap(true, false) {
		close(w.started)
	}
	return w.Conn.Write(p)
}

func newUpgradeBusFixture(t *testing.T, steps []upgradeBusStep) (context.Context, upgradeUnitBus, *watchedBusWrite) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	local, peer := net.Pipe()
	wire := &watchedBusWrite{Conn: local, started: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		err := serveUpgradeBus(peer, steps)
		if err != nil {
			peer.Close()
		}
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		local.Close()
		peer.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	start, release := context.WithCancel(ctx)
	b, err := authenticateUpgradeBus(start, wire)
	release()
	if err != nil {
		t.Fatal("authentication failed")
	}
	t.Cleanup(func() { _ = b.close() })
	return ctx, b, wire
}

func TestUpgradeSystemBusConnectionIdentity(t *testing.T) {
	for _, names := range [][]string{{":1.25"}, {":1.25", ":1.25"}} {
		if upgradeConnectionName(names) != ":1.25" {
			t.Fatal("missing connection identity")
		}
	}
	for _, names := range [][]string{nil, {""}, {"bad"}, {":1.2", ":1.3"}, {":1.2", upgradeManager}, {":1.2", ":1.2", ":1.2"}} {
		if upgradeConnectionName(names) != "" {
			t.Fatal("accepted ambiguous connection identity")
		}
	}
}

func TestUpgradeSystemBusReferences(t *testing.T) {
	ops := []upgradeBusStep{
		{"RefUnit", nodeUnitName, nil, ""},
		{"RefUnit", helperUnitName, nil, ""},
		{"GetNameOwner", upgradeManager, upgradeTestOwner, ""},
		{"UnrefUnit", helperUnitName, nil, ""},
		{"UnrefUnit", nodeUnitName, nil, ""},
	}
	ctx, b, _ := newUpgradeBusFixture(t, append(upgradeOwnerSteps(), ops...))
	if _, err := b.owner(context.Background()); err != ErrRecoveryRequired {
		t.Fatal("accepted unbounded context")
	}
	id, err := b.owner(ctx)
	if err != nil || id != upgradeTestOwner {
		t.Fatal("owner")
	}
	for _, unit := range []string{"", networkUnitName, "other.service", nodeUnitName + "\x00"} {
		if b.reference(ctx, id, unit, true) != ErrRecoveryRequired {
			t.Fatal("unexpected unit")
		}
	}
	for _, op := range ops {
		if op.method == "GetNameOwner" {
			if again, err := b.owner(ctx); err != nil || again != id {
				t.Fatal("lost pinned owner")
			}
		} else if err := b.reference(ctx, id, op.arg, op.method == "RefUnit"); err != nil {
			t.Fatal(op.method)
		}
	}
	if b.close() != nil || b.reference(ctx, id, nodeUnitName, true) != ErrRecoveryRequired {
		t.Fatal("close did not retire the connection")
	}
}

func TestUpgradeSystemBusRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		step int
		want any
	}{
		{"well-known", 0, upgradeManager}, {"noncanonical", 0, ":1.02"},
		{"self", 0, ":1.25"}, {"nonroot", 1, uint32(1)}, {"wrong-type", 1, int32(0)},
		{"wrong-pid", 2, uint32(2)}, {"replaced", 3, ":1.99"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := upgradeOwnerSteps()[:tc.step+1]
			steps[tc.step].reply = tc.want
			ctx, b, _ := newUpgradeBusFixture(t, steps)
			if id, err := b.owner(ctx); id != "" || err != ErrRecoveryRequired {
				t.Fatal("accepted invalid manager")
			}
		})
	}
	for _, name := range []string{"changed-owner", "other-destination", "wrong-sender", "nonempty-reply"} {
		t.Run(name, func(t *testing.T) {
			steps := upgradeOwnerSteps()
			switch name {
			case "changed-owner":
				steps = append(steps, upgradeBusStep{"GetNameOwner", upgradeManager, ":1.22", ""})
			case "wrong-sender":
				steps = append(steps, upgradeBusStep{"RefUnit", nodeUnitName, nil, ":1.22"})
			case "nonempty-reply":
				steps = append(steps, upgradeBusStep{"RefUnit", nodeUnitName, true, ""})
			}
			ctx, b, wire := newUpgradeBusFixture(t, steps)
			id, err := b.owner(ctx)
			if err != nil {
				t.Fatal("initial owner")
			}
			switch name {
			case "changed-owner":
				_, err = b.owner(ctx)
			case "other-destination":
				wire.arm.Store(true)
				err = b.reference(ctx, ":1.22", nodeUnitName, true)
				if !wire.arm.Load() {
					t.Fatal("sent a request to an unpinned destination")
				}
			default:
				err = b.reference(ctx, id, nodeUnitName, true)
			}
			if err != ErrRecoveryRequired || b.reference(ctx, id, nodeUnitName, true) != ErrRecoveryRequired {
				t.Fatal("uncertain connection reusable")
			}
		})
	}
}

func TestUpgradeSystemBusBlockedIO(t *testing.T) {
	t.Run("auth-read", func(t *testing.T) {
		wire, peer := net.Pipe()
		defer wire.Close()
		defer peer.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := authenticateUpgradeBus(ctx, wire)
			done <- err
		}()
		if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := bufio.NewReader(peer).ReadString('\n'); err != nil {
			t.Fatal("missing initial auth")
		}
		select {
		case err := <-done:
			if err != ErrRecoveryRequired {
				t.Fatal("accepted silent bus")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("authentication blocked")
		}
	})
	t.Run("cancel-write", func(t *testing.T) {
		ctx, b, wire := newUpgradeBusFixture(t, upgradeOwnerSteps())
		id, err := b.owner(ctx)
		if err != nil {
			t.Fatal("initial owner")
		}
		child, cancel := context.WithCancel(ctx)
		defer cancel()
		wire.arm.Store(true)
		done := make(chan error, 1)
		go func() { done <- b.reference(child, id, helperUnitName, true) }()
		select {
		case <-wire.started: // No reader remains on the peer after the owner check.
			cancel()
		case <-time.After(time.Second):
			t.Fatal("missing reference write")
		}
		select {
		case err := <-done:
			if err != ErrRecoveryRequired {
				t.Fatal("accepted canceled dispatch")
			}
		case <-time.After(time.Second):
			t.Fatal("socket write outlived cancellation")
		}
	})
}
