package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestUpgradeStartChannel(t *testing.T) {
	for _, name := range []string{"accepted", "unbounded", "canceled", "missing_marker", "existing_ack", "dial_error", "no_connection", "wrong_node", "wrong_pending", "wrong_invocation", "wrong_sequence", "marker_exchange", "identity_exchange", "state_exchange", "lost_lock", "revoked", "late_cancel", "heartbeat_error"} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			open, dir := commandClientFixture(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") }))
			c := open()
			defer c.Close()
			d := testUpgradeAckTarget(t, dir)
			ack := upgradeAckFixture()
			t.Setenv("INVOCATION_ID", ack.Invocation)
			raw, err := json.Marshal(ack.Pending)
			must(err)
			marker := filepath.Join(dir, ServiceUpgradePendingFile)
			if name != "missing_marker" {
				must(os.WriteFile(marker, raw, 0400))
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second*10)
			defer cancel()
			wantDial := 1
			switch name {
			case "unbounded":
				ctx = context.Background()
				wantDial = 0
			case "canceled":
				cancel()
				wantDial = 0
			case "missing_marker":
				wantDial = 0
			case "existing_ack":
				must(os.WriteFile(filepath.Join(dir, upgradeAckName), nil, 0400))
				wantDial = 0
			}
			pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
			must(err)
			defer unix.Close(pair[1])
			f := os.NewFile(uintptr(pair[0]), "test")
			conn, err := net.FileConn(f)
			f.Close()
			must(err)
			defer conn.Close()
			dials, beats := 0, 0
			dial := func(step context.Context, p upgradegrant.Pending) (*net.UnixConn, upgradegrant.HeartbeatAck, error) {
				dials++
				if p != ack.Pending || step != ctx || dials != 1 || !c.mu.TryLock() {
					t.Fatal("unexpected dial")
				}
				c.mu.Unlock()
				got := ack
				switch name {
				case "dial_error":
					return conn.(*net.UnixConn), got, unix.EIO
				case "no_connection":
					return nil, got, nil
				case "wrong_node":
					got.Node = strings.Repeat("f", 32)
				case "wrong_pending":
					got.Pending.Plan = strings.Repeat("e", 64)
				case "wrong_invocation":
					got.Invocation = strings.Repeat("e", 32)
				case "wrong_sequence":
					got.Sequence++
				case "marker_exchange":
					must(os.Rename(marker, marker+".old"))
					must(os.WriteFile(marker, raw, 0400))
				case "identity_exchange":
					must(c.save())
				case "state_exchange":
					must(os.Rename(dir, dir+".old"))
					must(os.Mkdir(dir, 0700))
				case "lost_lock":
					must(unix.Flock(int(c.lock.Fd()), unix.LOCK_UN))
				case "revoked":
					c.revoked = true
				case "late_cancel":
					cancel()
				}
				return conn.(*net.UnixConn), got, nil
			}
			heartbeat := func(step context.Context, state *os.File, got upgradegrant.HeartbeatAck, sock *net.UnixConn) error {
				beats++
				if step != ctx || state != d.state || got != ack || sock != conn || dials != 1 || beats != 1 {
					t.Fatal("unbound heartbeat")
				}
				if name == "heartbeat_error" {
					return ErrNodeRevoked
				}
				return nil
			}
			err = d.start(ctx, c, dial, heartbeat)
			if dials != wantDial {
				t.Fatalf("dials %d, want %d", dials, wantDial)
			}
			if dials > 0 && name != "no_connection" {
				if _, e := conn.Write([]byte("unexpected")); !errors.Is(e, net.ErrClosed) {
					t.Fatal("channel remained open")
				}
			}
			switch name {
			case "accepted":
				if err != nil || beats != 1 {
					t.Fatal("no controlled start", err)
				}
			case "heartbeat_error":
				if err != ErrNodeRevoked || beats != 1 {
					t.Fatal("lost heartbeat error")
				}
			default:
				if err != errUpgradeAck || beats != 0 {
					t.Fatal("unexpected heartbeat", err)
				}
			}
		})
	}
}
