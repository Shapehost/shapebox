//go:build linux || darwin

package userclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Interrupt only the custodian's acknowledgement. The handshake and request
// reach the real server, which has already synced the independent pin.
type custodyReplyConn struct {
	net.Conn
	lose bool
}

func (c *custodyReplyConn) Write(p []byte) (int, error) {
	if c.lose {
		c.Conn.Close()
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func TestUpgradeOperatorCustody(t *testing.T) {
	for _, name := range []string{"retained", "refused", "lost_ack"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			client, server := exchangeTLS(t, "custodian.test", upgradegrant.CustodyALPN)
			clientPin := sha256.Sum256(client.Certificates[0].Certificate[0])
			serverPin := sha256.Sum256(server.Certificates[0].Certificate[0])
			f := coordinatorFixture()
			node, plan := f.Node, f.Pending.Plan
			local, remote := privateDir(t), privateDir(t)
			var replies []<-chan error
			connect := func(writable, lose bool) serviceinstall.OperatorPinClient {
				return serviceinstall.OperatorPinClient{Node: node, Plan: plan, Open: func(step context.Context) (*upgradegrant.CustodyStream, error) {
					left, right := net.Pipe()
					replied := make(chan error, 1)
					replies = append(replies, replied)
					go func() {
						defer right.Close()
						peer := &custodyReplyConn{Conn: right}
						stream, err := upgradegrant.OpenCustodyStream(ctx, tls.Server(peer, server), clientPin)
						if err != nil {
							replied <- err
							return
						}
						defer stream.Close()
						dir, err := os.Open(remote)
						if err != nil {
							replied <- err
							return
						}
						peer.lose = lose
						err = serviceinstall.ServeOperatorPin(ctx, stream, dir, node, plan, writable)
						if e := dir.Close(); err == nil {
							err = e
						}
						replied <- err
					}()
					return upgradegrant.OpenCustodyStream(step, tls.Client(left, client), serverPin)
				}}
			}
			check := func(count int, success bool) {
				t.Helper()
				if len(replies) != count {
					t.Fatal("unexpected custody requests", len(replies), count)
				}
				for _, reply := range replies {
					select {
					case err := <-reply:
						if (err == nil) != success {
							t.Fatal("unexpected custody outcome", err)
						}
					case <-ctx.Done():
						t.Fatal("custody server timed out")
					}
				}
				replies = nil
			}
			dir, err := os.Open(local)
			if err != nil {
				t.Fatal(err)
			}
			writer := connect(name != "refused", name == "lost_ack")
			scenario := "rollback"
			if name != "retained" {
				scenario = "retention_failure"
			}
			var expected upgradegrant.RollbackHeartbeatConfirmation
			runUpgradeOperatorExchange(t, scenario, func(start context.Context, r upgradegrant.RollbackHeartbeatRegistration) (func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error, error) {
				retain, err := writer.PrepareRetention(start, dir, r)
				if err != nil {
					return nil, err
				}
				return func(step context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
					expected = c
					return retain(step, c)
				}, nil
			})
			if err := dir.Close(); err != nil {
				t.Fatal(err)
			}
			if name == "retained" {
				check(3, true)
			} else {
				check(1, false)
			}
			// Recovery reopens the operator directory and uses a read-only peer.
			// An ambiguous publish must never be retried, even when the pin survived.
			reopened, err := os.Open(local)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			reader := connect(false, false).Archive(reopened)
			reader.Publish = nil
			got, err := reader.Load(ctx)
			if name == "refused" {
				if err == nil || got != (upgradegrant.RollbackHeartbeatConfirmation{}) {
					t.Fatal("unpublished confirmation released")
				}
				check(1, false)
				return
			}
			if err != nil || got != expected {
				t.Fatal("cold confirmation did not match the operator's observation", err)
			}
			check(2, true)
		})
	}
}
