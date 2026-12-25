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
	for _, name := range []string{"release_version", "release_bad_nonce", "release_refused", "release_no_confirmation", "release_wrong_nonce", "release_reflected", "release_extra_confirmation", "release_confirmation_version", "release_confirmation_mismatch", "release_confirmation_timeout", "wrong_conn", "release_missing", "release_duplicate", "release_mismatch", "release_pid", "release_address", "release_noncanonical", "release_oversize", "release_timeout", "release_canceled", "release_wrong_kind", "round_trip", "occupied", "wrong_node", "wrong_root", "wrong_pid", "wrong_plan", "invalid", "canceled", "unbounded", "timeout", "closed", "duplicate", "oversize", "noncanonical", "wrong_version", "wrong_pending"} {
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
			release := strings.HasPrefix(name, "release_")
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
				switch {
				case name == "wrong_root":
				case name == "wrong_conn":
					if listener.SendStart(ctx, &net.UnixConn{}, pid, ack) == nil || listener.SendStart(ctx, conn, pid, ack) == nil {
						t.Fatal("granted after wrong connection")
					}
					conn.Close()
				case name == "round_trip" || release:
					if err := listener.SendStart(ctx, conn, pid, ack); err != nil {
						t.Fatal(err)
					}
					if listener.SendStart(ctx, conn, pid, ack) == nil {
						t.Fatal("sent grant twice")
					}
				case name == "wrong_pid" || name == "wrong_plan":
					altered := ack
					if name == "wrong_pid" {
						pid++
					} else {
						altered.Pending.Plan = strings.Repeat("f", 64)
					}
					if listener.SendStart(ctx, conn, pid, altered) == nil {
						t.Fatal("incorrect binding")
					}
					conn.Close()
				default:
					packet := startPacket{startVersion, pid, ack}
					if name == "wrong_version" {
						packet.Version = 2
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
			if name != "round_trip" && !release {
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
			switch name {
			case "round_trip", "release_refused", "release_no_confirmation", "release_wrong_nonce", "release_reflected", "release_extra_confirmation", "release_confirmation_version", "release_confirmation_mismatch", "release_confirmation_timeout":
				sent := make(chan error, 1)
				step := ctx
				if name == "release_confirmation_timeout" {
					var stop context.CancelFunc
					step, stop = context.WithTimeout(ctx, 50*time.Millisecond)
					defer stop()
				}
				go func() { sent <- a.sendRelease(step, conn, pid, pub) }()
				if name == "round_trip" || name == "release_refused" {
					checks := 0
					err := a.awaitRelease(ctx, r.conn, pub, func() bool {
						select {
						case <-sent:
							t.Fatal("installer returned before final check")
						default:
						}
						checks++
						return name == "round_trip"
					})
					if checks != 1 || (err == nil) != (name == "round_trip") {
						t.Fatal("unexpected agent release", checks, err)
					}
					if name == "release_refused" {
						r.conn.CloseWrite()
					}
				} else if name != "release_confirmation_timeout" {
					packet, err := readReleasePacket(ctx, r.conn)
					if err != nil {
						t.Fatal(err)
					}
					packet.Kind = "confirmed"
					switch name {
					case "release_no_confirmation":
						if err := r.conn.CloseWrite(); err != nil {
							t.Fatal(err)
						}
					case "release_wrong_nonce":
						packet.Nonce = strings.Repeat("a", 64)
					case "release_reflected":
						packet.Kind = "release"
					case "release_confirmation_version":
						packet.Version = 2
					case "release_confirmation_mismatch":
						packet.Verified.Inode++
					case "release_extra_confirmation":
						payload, err := json.Marshal(packet)
						if err != nil {
							t.Fatal(err)
						}
						if _, err := r.conn.Write(payload); err != nil {
							t.Fatal(err)
						}
					}
					if name != "release_no_confirmation" && packet.send(ctx, r.conn) != nil {
						t.Fatal("failed to send test confirmation")
					}
				}
				if err := <-sent; (err == nil) != (name == "round_trip") {
					t.Fatal("unexpected installer result", err)
				}
				return
			case "release_missing":
				if err := conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			case "release_timeout":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 10*time.Millisecond)
				defer stop()
			case "release_canceled":
				cancel()
			default:
				packet := releasePacket{startVersion, "release", pid, strings.Repeat("a", 64), pub}
				switch name {
				case "release_mismatch":
					packet.Verified.Inode++
				case "release_address":
					altered := pub
					altered.Ack.Pending.Plan = strings.Repeat("a", 64)
					if a.sendRelease(ctx, conn, pid, altered) == nil {
						t.Fatal("wrong address accepted")
					}
					pub = altered
				case "release_version":
					packet.Version = 2
				case "release_bad_nonce":
					packet.Nonce = "bad"
				}
				if name == "release_pid" {
					if a.sendRelease(ctx, conn, pid+1, pub) == nil {
						t.Fatal("wrong peer accepted")
					}
					packet.PID++
				}
				payload, err := json.Marshal(packet)
				if err != nil {
					t.Fatal(err)
				}
				switch name {
				case "release_wrong_kind":
					payload, err = json.Marshal(startPacket{startVersion, pid, ack})
					if err != nil {
						t.Fatal(err)
					}
				case "release_noncanonical":
					payload = append(payload, ' ')
				case "release_oversize":
					payload = append(payload, make([]byte, publicationLimit)...)
				case "release_duplicate":
					if _, err := conn.Write(payload); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := conn.Write(payload); err != nil {
					t.Fatal(err)
				}
				if err := conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			if a.awaitRelease(ctx, r.conn, pub, func() bool {
				t.Fatal("checked files before validating release and EOF")
				return true
			}) == nil {
				t.Fatal("released without exact confirmation")
			}
		})
	}
}
