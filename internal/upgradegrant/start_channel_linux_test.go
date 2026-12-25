package upgradegrant

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestStartChannel(t *testing.T) {
	for _, name := range []string{"round_trip", "occupied", "wrong_node", "wrong_root", "wrong_pid", "wrong_plan", "invalid", "canceled", "unbounded", "timeout", "closed", "duplicate", "oversize", "noncanonical", "wrong_version", "wrong_pending"} {
		t.Run(name, func(t *testing.T) {
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
			a := startAccounts{uid, gid, uid, gid}
			p := Pending{Authorization: strings.Repeat("a", 64), Plan: fmt.Sprintf("%064x", os.Getpid())}
			ack := HeartbeatAck{Version: 1, Node: strings.Repeat("b", 32), Invocation: strings.Repeat("c", 32), Generation: strings.Repeat("d", 64), Sequence: 23, Pending: p}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if name == "invalid" {
				if l, err := a.listen(ctx, Pending{}); err == nil || l != nil {
					t.Fatal("invalid listener")
				}
				if c, got, err := a.dial(ctx, Pending{}); err == nil || c != nil || got != (HeartbeatAck{}) {
					t.Fatal("invalid dial")
				}
				return
			}
			client := a
			if name == "wrong_node" {
				a.nodeUID++
			}
			if name == "wrong_root" {
				client.installerGID++
			}
			listener, err := a.listen(ctx, p)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			switch name {
			case "occupied":
				if other, err := a.listen(ctx, p); err == nil || other != nil {
					t.Fatal("replaced existing listener")
				}
				return
			case "closed", "canceled", "unbounded", "timeout":
				step := ctx
				switch name {
				case "closed":
					if listener.Close() != nil || listener.Close() != nil {
						t.Fatal("close")
					}
				case "canceled":
					cancel()
				case "unbounded":
					step = context.Background()
				case "timeout":
					var stop context.CancelFunc
					step, stop = context.WithTimeout(ctx, 10*time.Millisecond)
					defer stop()
				}
				if c, pid, err := listener.Accept(step); err == nil || pid != 0 || c != nil {
					t.Fatal("accepted after refusal")
				}
				if c, pid, err := listener.Accept(ctx); err == nil || pid != 0 || c != nil {
					t.Fatal("reused listener")
				}
				return
			}
			type result struct {
				conn *net.UnixConn
				got  HeartbeatAck
				err  error
			}
			done := make(chan result, 1)
			go func() { c, got, e := client.dial(ctx, p); done <- result{c, got, e} }()
			conn, pid, err := listener.Accept(ctx)
			if name == "wrong_node" {
				if err == nil || conn != nil || pid != 0 {
					t.Fatal("wrong node accepted")
				}
			} else {
				if err != nil || pid != os.Getpid() {
					t.Fatal("accept", err, pid)
				}
				defer conn.Close()
				switch name {
				case "wrong_root":
				case "round_trip":
					if err := a.send(ctx, conn, pid, ack); err != nil {
						t.Fatal(err)
					}
					if a.send(ctx, conn, pid, ack) == nil {
						t.Fatal("sent grant twice")
					}
				case "wrong_pid", "wrong_plan":
					altered := ack
					if name == "wrong_pid" {
						pid++
					} else {
						altered.Pending.Plan = strings.Repeat("f", 64)
					}
					if a.send(ctx, conn, pid, altered) == nil {
						t.Fatal("incorrect binding")
					}
					conn.Close()
				default:
					packet := startPacket{1, pid, ack}
					if name == "wrong_version" {
						packet.Version++
					}
					if name == "wrong_pending" {
						packet.Expected.Pending.Authorization = strings.Repeat("e", 64)
					}
					raw, err := json.Marshal(packet)
					if err != nil {
						t.Fatal(err)
					}
					switch name {
					case "oversize":
						raw = append(raw, make([]byte, publicationLimit)...)
					case "noncanonical":
						raw = append(raw, ' ')
					case "duplicate":
						raw = append([]byte(`{"version":1,`), raw[1:]...)
					}
					if _, err := conn.Write(raw); err != nil {
						t.Fatal(err)
					}
					if err := conn.CloseWrite(); err != nil {
						t.Fatal(err)
					}
				}
			}
			if c, id, e := listener.Accept(ctx); e == nil || id != 0 || c != nil {
				t.Fatal("listener reused")
			}
			r := <-done
			if r.conn != nil {
				defer r.conn.Close()
			}
			if name != "round_trip" {
				if r.conn != nil || r.got != (HeartbeatAck{}) || r.err == nil {
					t.Fatal("unexpected grant")
				}
				return
			}
			if r.conn == nil || r.got != ack || r.err != nil {
				t.Fatal("grant missing", r.err)
			}
			raw, err := json.Marshal(ack)
			if err != nil {
				t.Fatal(err)
			}
			pub := Publication{Ack: ack, Device: 7, Inode: 21, ChangedSec: 123, Size: int64(len(raw))}
			if err := pub.send(ctx, r.conn, uid, gid); err != nil {
				t.Fatal(err)
			}
			got, id, err := receivePublication(ctx, conn, uid, gid)
			if err != nil || id != pid || got != pub {
				t.Fatal("publication mismatch", err)
			}
		})
	}
}
