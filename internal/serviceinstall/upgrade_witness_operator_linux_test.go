package serviceinstall

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestInstalledWitnessOperator(t *testing.T) {
	for _, name := range []string{
		"freeze", "no_listener", "closed_listener", "no_peer", "same_identity", "client_identity", "no_roots",
		"no_await", "no_confirmation", "no_archive", "bad_node", "bad_plan", "no_publish", "no_current", "canceled",
		"missing_confirmation_custody", "missing_invocation_observer", "shared_observer_custody",
		"late_cancel", "late_archive", "await_failure", "cancel_during_await", "prewired_confirmation", "prewired_retention",
		"bad_registration", "wrong_node", "wrong_plan", "enrolled_peer", "enrolled_server", "missing_stopped_evidence",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			now := time.Now().UTC().Truncate(time.Second)
			r := upgradegrant.RollbackHeartbeatRegistration{
				Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 23,
				Generation: hash([]byte("restored")), SourceGeneration: hash([]byte("source")),
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: hash([]byte("previous")), PlanSHA256: hash([]byte("plan")), AuthorizationSHA256: hash([]byte("auth"))},
				IssuerHeadSHA256: hash([]byte("issuer")), RollbackIntentSHA256: hash([]byte("intent")),
				Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
			}
			if !r.Valid() {
				t.Fatal("invalid fixture")
			}
			client, server := custodyTLSFixture(t)
			socket, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			peer := sha256.Sum256(client.Certificates[0].Certificate[0])
			local := sha256.Sum256(server.Certificates[0].Certificate[0])
			listener := UpgradeListener{Listener: socket, Identity: server.Certificates[0], Roots: server.ClientCAs, Peer: peer}
			path := t.TempDir()
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			}
			dir, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			endpoint := func() UpgradeEndpoint {
				c, s := custodyTLSFixture(t)
				return UpgradeEndpoint{Address: socket.Addr().String(), ServerName: c.ServerName, Roots: c.RootCAs, Identity: c.Certificates[0], Peer: sha256.Sum256(s.Certificates[0].Certificate[0])}
			}
			channels := witnessChannels{
				dir: dir, node: r.Node, plan: r.Binding.PlanSHA256,
				confirmation: endpoint(), custody: endpoint(), enrolled: r.Certificate,
				operatorCustody: [2][32]byte{{2}, {3}}, confirmationCustody: [2][32]byte{{4}, {5}},
				invocationObserver: [2][32]byte{{6}, {7}},
			}
			confirmation := func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
				t.Fatal("requested confirmation before review")
				return upgradegrant.RollbackHeartbeatConfirmation{}, nil
			}
			candidate := modernRestartObserver{registration: r}
			calls := 0
			await := func(context.Context) (modernRestartObserver, error) {
				calls++
				switch name {
				case "await_failure":
					return candidate, os.ErrInvalid
				case "cancel_during_await":
					cancel()
				}
				return candidate, nil
			}
			reject := true
			switch name {
			case "no_listener":
				listener.Listener = nil
			case "closed_listener":
				socket.Close()
			case "no_peer":
				listener.Peer = [32]byte{}
			case "same_identity":
				listener.Peer = local
			case "client_identity":
				listener.Identity, listener.Peer = client.Certificates[0], local
			case "no_roots":
				listener.Roots = nil
			case "no_await":
				await = nil
			case "no_confirmation":
				channels.confirmation = UpgradeEndpoint{}
			case "missing_confirmation_custody":
				channels.confirmationCustody = [2][32]byte{}
			case "missing_invocation_observer":
				channels.invocationObserver = [2][32]byte{}
			case "shared_observer_custody":
				channels.invocationObserver[0] = channels.confirmationCustody[1]
			case "no_archive":
				channels.dir = nil
			case "bad_node":
				channels.node = ""
			case "bad_plan":
				channels.plan = ""
			case "no_publish":
				channels.custody.Identity.PrivateKey = nil
			case "no_current":
				channels.custody.Peer = [32]byte{}
			case "canceled":
				cancel()
			default:
				reject = false
			}
			channels.listener = listener
			op, err := newInstalledOperator(ctx, channels, await)
			if calls != 0 {
				t.Fatal("constructor awaited a restart")
			}
			if reject {
				if err != ErrRecoveryRequired || op != nil {
					t.Fatalf("constructor returned operator=%t, error=%v", op != nil, err)
				}
				return
			}
			if err != nil || !op.available() || op.observer == nil || op.load == nil {
				t.Fatalf("incomplete operator, error=%v", err)
			}
			if !op.rollbackReady(ctx, r.Node, r.Binding.PlanSHA256, r.Certificate) || op.rollbackReady(ctx, strings.Repeat("b", 32), r.Binding.PlanSHA256, r.Certificate) || op.rollbackReady(ctx, r.Node, hash(nil), r.Certificate) || op.rollbackReady(ctx, r.Node, r.Binding.PlanSHA256, [32]byte{9}) {
				t.Fatal("wrong locked attempt accepted or reviewed attempt refused")
			}
			wantCalls := 1
			switch name {
			case "freeze":
				roots := listener.Roots.Clone()
				leaf, err := x509.ParseCertificate(client.Certificates[0].Certificate[0])
				if err != nil {
					t.Fatal(err)
				}
				listener.Roots.AddCert(leaf)
				listener.Identity.Certificate[0][0] ^= 1
				if !op.available() || !op.listener.Roots.Equal(roots) || op.listener.Peer != peer ||
					sha256.Sum256(op.listener.Identity.Certificate[0]) != local {
					t.Fatal("operator lost the reviewed TLS identity or trust roots")
				}
				return
			case "late_cancel":
				cancel()
				wantCalls = 0
			case "late_archive":
				if err := os.WriteFile(filepath.Join(path, channels.plan+".health"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				wantCalls = 0
			case "prewired_confirmation":
				candidate.operator = confirmation
			case "prewired_retention":
				candidate.retain = op.witness.retain
			case "bad_registration":
				candidate.registration.Sequence = 0
			case "wrong_node":
				candidate.registration.Node = strings.Repeat("b", 32)
			case "wrong_plan":
				candidate.registration.Binding.PlanSHA256 = hash([]byte("another plan"))
			case "enrolled_peer":
				candidate.registration.Certificate = peer
			case "enrolled_server":
				candidate.registration.Certificate = local
			}
			if wantCalls == 0 && op.rollbackReady(ctx, r.Node, r.Binding.PlanSHA256, r.Certificate) {
				t.Fatal("stale archive or cancellation accepted before shutdown")
			}
			got, err := op.observer(ctx)
			if err != ErrRecoveryRequired || !reflect.DeepEqual(got, modernRestartObserver{}) || calls != wantCalls || op.used.Load() {
				t.Fatalf("observer rejection error=%v, awaits=%d, used=%t", err, calls, op.used.Load())
			}
		})
	}
}
