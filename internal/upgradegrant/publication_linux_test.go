package upgradegrant

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func publicationPair(t *testing.T, kind int) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var conns [2]*net.UnixConn
	for i, fd := range pair {
		f := os.NewFile(uintptr(fd), "publication")
		conn, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conns[i] = conn.(*net.UnixConn)
	}
	return conns[0], conns[1]
}

func TestPublication(t *testing.T) {
	for _, name := range []string{"round_trip", "wrong_uid", "wrong_gid", "stream", "datagram", "canceled", "unbounded", "timeout", "duplicate", "oversize", "noncanonical", "invalid_file", "closed"} {
		t.Run(name, func(t *testing.T) {
			p := Publication{Ack: HeartbeatAck{Version: 1, Node: strings.Repeat("a", 32), Invocation: strings.Repeat("b", 32), Generation: strings.Repeat("c", 64), Sequence: 23, Pending: Pending{Authorization: strings.Repeat("d", 64), Plan: strings.Repeat("e", 64)}}, Device: 42, Inode: 32, ChangedSec: 123, ChangedNsec: 456}
			ack, err := json.Marshal(p.Ack)
			if err != nil {
				t.Fatal(err)
			}
			p.Size = int64(len(ack))
			kind := unix.SOCK_SEQPACKET
			if name == "stream" {
				kind = unix.SOCK_STREAM
			}
			if name == "datagram" {
				kind = unix.SOCK_DGRAM
			}
			send, receive := publicationPair(t, kind)
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			switch name {
			case "round_trip":
				if err := p.send(ctx, send, uid, gid); err != nil {
					t.Fatal(err)
				}
				got, pid, err := receivePublication(ctx, receive, uid, gid)
				if err != nil || got != p || pid != os.Getpid() {
					t.Fatal("missing publication or peer")
				}
				return
			case "closed":
				send.Close()
			case "timeout":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 10*time.Millisecond)
				defer stop()
			case "duplicate", "oversize", "noncanonical", "invalid_file":
				if name == "invalid_file" {
					p.Size++
				}
				raw, err := json.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				switch name {
				case "duplicate":
					raw = append([]byte(`{"device":42,`), raw[1:]...)
				case "oversize":
					raw = append(raw, make([]byte, publicationLimit)...)
				case "noncanonical":
					raw = append(raw, ' ')
				}
				if _, err := send.Write(raw); err != nil {
					t.Fatal(err)
				}
			default:
				switch name {
				case "wrong_uid":
					uid++
				case "wrong_gid":
					gid++
				case "canceled":
					cancel()
				case "unbounded":
					ctx = context.Background()
				}
				if p.send(ctx, send, uid, gid) == nil {
					t.Fatal("unexpected send")
				}
			}
			got, pid, err := receivePublication(ctx, receive, uid, gid)
			if err == nil || got != (Publication{}) || pid != 0 {
				t.Fatal("accepted uncertain publication")
			}
		})
	}
}
