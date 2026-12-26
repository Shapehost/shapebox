package upgradegrant

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRollbackChannel(t *testing.T) {
	for _, name := range []string{"round_trip", "invalid", "unbounded", "expired", "occupied", "wrong_node", "wrong_installer", "wrong_pid", "wrong_invocation", "cancel_accept", "cancel_dial", "cancel_release", "wrong_generation", "wrong_sequence", "wrong_restart", "early", "future", "lost_identity", "reflect", "extra", "noncanonical", "oversize", "wrong_challenge", "missing_confirmation"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
			installer := startAccounts{uid, gid, uid, gid}
			node := installer
			now := time.Now().UTC().Truncate(time.Second)
			r := RollbackHeartbeatRegistration{
				Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 15,
				Generation: strings.Repeat("1", 64), SourceGeneration: strings.Repeat("2", 64),
				Binding:          ReplayBinding{FromReceiptSHA256: strings.Repeat("3", 64), PlanSHA256: fmt.Sprintf("%064x", os.Getpid()), AuthorizationSHA256: strings.Repeat("5", 64)},
				IssuerHeadSHA256: strings.Repeat("6", 64), RollbackIntentSHA256: strings.Repeat("7", 64), Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
			}
			id := strings.Repeat("c", 32)
			switch name {
			case "invalid", "unbounded", "expired":
				bad := ctx
				if name == "invalid" {
					r.Sequence = 0
				}
				if name == "unbounded" {
					bad = context.Background()
				}
				if name == "expired" {
					r.Expires = now.Add(-time.Second)
				}
				if l, e := installer.listenRollback(bad, r); l != nil || e == nil {
					t.Fatal("invalid listener")
				}
				if a, e := node.dialRollback(bad, r, id); a != nil || e == nil {
					t.Fatal("invalid dial")
				}
				return
			case "wrong_node":
				installer.nodeUID++
			case "wrong_installer":
				node.installerGID++
			}
			listener, err := installer.listenRollback(ctx, r)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			switch name {
			case "occupied":
				if other, e := installer.listenRollback(ctx, r); other != nil || e == nil {
					t.Fatal("occupied address replaced")
				}
				return
			case "cancel_accept":
				step, end := context.WithCancel(ctx)
				end()
				if p, pid, e := listener.Accept(step); p != nil || pid != 0 || e == nil {
					t.Fatal("accepted after cancellation")
				}
				if p, pid, e := listener.Accept(ctx); p != nil || pid != 0 || e == nil {
					t.Fatal("reused listener")
				}
				return
			}
			client, cancelClient := context.WithCancel(ctx)
			defer cancelClient()
			type dialResult struct {
				agent *RollbackAgent
				err   error
			}
			done := make(chan dialResult, 1)
			go func() {
				local := r
				local.Intent = r.Intent.In(time.FixedZone("operator", 7200))
				agent, e := node.dialRollback(client, local, id)
				done <- dialResult{agent, e}
			}()
			peer, pid, err := listener.Accept(ctx)
			if name == "wrong_node" {
				if err == nil || peer != nil || pid != 0 {
					t.Fatal("unexpected service peer")
				}
				if d := <-done; d.err == nil || d.agent != nil {
					t.Fatal("unauthorized peer")
				}
				return
			}
			if err != nil || pid != os.Getpid() {
				t.Fatal("accept", err, pid)
			}
			defer peer.Close()
			if p, _, e := listener.Accept(ctx); e == nil || p != nil {
				t.Fatal("repeated accept")
			}
			if name == "cancel_dial" {
				cancelClient()
				if d := <-done; d.err == nil || d.agent != nil {
					t.Fatal("wait survived cancellation")
				}
				return
			}
			observed := id
			if name == "wrong_pid" {
				pid++
			}
			if name == "wrong_invocation" {
				observed = strings.Repeat("b", 32)
			}
			copied := *peer
			err = peer.Authorize(ctx, pid, observed)
			if copied.Authorize(ctx, os.Getpid(), id) == nil {
				t.Fatal("copied grant reused")
			}
			d := <-done
			if name == "wrong_installer" || name == "wrong_pid" || name == "wrong_invocation" {
				if err == nil || d.err == nil || d.agent != nil {
					t.Fatal("unexpected grant", err, d.err)
				}
				return
			}
			if err != nil || d.err != nil || d.agent == nil {
				t.Fatal("grant", err, d.err)
			}
			agent := d.agent
			defer agent.Close()
			confirmation := RollbackHeartbeatConfirmation{Registration: r, Invocation: id, AcceptedAt: time.Now()}
			switch name {
			case "wrong_generation":
				confirmation.Registration.Generation = strings.Repeat("b", 64)
			case "wrong_sequence":
				confirmation.Registration.Sequence++
			case "wrong_restart":
				confirmation.Invocation = strings.Repeat("d", 32)
			case "early":
				confirmation.AcceptedAt = now.Add(-10 * time.Second)
			case "future":
				confirmation.AcceptedAt = time.Now().Add(time.Minute)
			case "cancel_release":
				cancelClient()
				if agent.AwaitRelease(ctx, func() error { return nil }) == nil {
					t.Fatal("release survived original cancellation")
				}
				return
			case "reflect", "extra", "noncanonical", "oversize":
				packet := rollbackPacket{"rollback-v1-release", peer.session.window.digest, pid, id, rollbackNonce()}
				if name == "reflect" {
					packet.Kind = "rollback-v1-confirmed"
				}
				raw, e := json.Marshal(packet)
				if e != nil {
					t.Fatal(e)
				}
				if name == "noncanonical" {
					raw = append(raw, ' ')
				}
				if name == "oversize" {
					raw = append(raw, make([]byte, publicationLimit)...)
				}
				if _, e = peer.session.conn.Write(raw); e != nil {
					t.Fatal(e)
				}
				if name == "extra" {
					if _, e = peer.session.conn.Write(raw); e != nil {
						t.Fatal(e)
					}
				}
				if e = peer.session.conn.CloseWrite(); e != nil {
					t.Fatal(e)
				}
				if agent.AwaitRelease(ctx, func() error { return nil }) == nil {
					t.Fatal("malformed release accepted")
				}
				return
			case "wrong_challenge", "missing_confirmation":
				result := make(chan error, 1)
				go func() { result <- peer.Release(ctx, confirmation) }()
				nonce, e := agent.session.read(ctx, "rollback-v1-release", true)
				if e != nil {
					t.Fatal(e)
				}
				if name == "wrong_challenge" {
					wrong := rollbackNonce()
					if nonce == wrong || agent.session.send(ctx, "rollback-v1-confirmed", wrong, true) != nil {
						t.Fatal("challenge fixture")
					}
				} else {
					agent.Close()
				}
				if <-result == nil {
					t.Fatal("unconfirmed release")
				}
				return
			}
			held := make(chan error, 1)
			go func() {
				held <- agent.AwaitRelease(ctx, func() error {
					if name == "lost_identity" {
						return errStartChannel
					}
					return nil
				})
			}()
			err = peer.Release(ctx, confirmation)
			agentErr := <-held
			if name == "round_trip" {
				if err != nil || agentErr != nil {
					t.Fatal("release", err, agentErr)
				}
			} else if err == nil || agentErr == nil {
				t.Fatal("unverified release", err, agentErr)
			}
			confirmation = RollbackHeartbeatConfirmation{Registration: r, Invocation: id, AcceptedAt: time.Now()}
			if copied.Release(ctx, confirmation) == nil || agent.AwaitRelease(ctx, func() error { return nil }) == nil {
				t.Fatal("repeated release")
			}
		})
	}
}
