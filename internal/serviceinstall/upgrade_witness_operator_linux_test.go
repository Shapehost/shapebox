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
			archive := rollbackWitnessArchive{
				dir: dir, node: r.Node, plan: r.Binding.PlanSHA256,
				publish: func(context.Context, string) error {
					t.Fatal("published before review")
					return nil
				},
				current: func(context.Context) (string, error) {
					t.Fatal("loaded before review")
					return "", nil
				},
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
				confirmation = nil
			case "no_archive":
				archive.dir = nil
			case "bad_node":
				archive.node = ""
			case "bad_plan":
				archive.plan = ""
			case "no_publish":
				archive.publish = nil
			case "no_current":
				archive.current = nil
			case "canceled":
				cancel()
			default:
				reject = false
			}
			op, err := newInstalledOperator(ctx, listener, await, confirmation, archive)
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
			if !op.rollbackReady(ctx, r.Node, r.Binding.PlanSHA256) || op.rollbackReady(ctx, strings.Repeat("b", 32), r.Binding.PlanSHA256) || op.rollbackReady(ctx, r.Node, hash(nil)) {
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
				if err := os.WriteFile(filepath.Join(path, archive.plan+".health"), nil, 0600); err != nil {
					t.Fatal(err)
				}
				wantCalls = 0
			case "prewired_confirmation":
				candidate.operator = confirmation
			case "prewired_retention":
				candidate.retain = archive.retain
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
			if wantCalls == 0 && op.rollbackReady(ctx, r.Node, r.Binding.PlanSHA256) {
				t.Fatal("stale archive or cancellation accepted before shutdown")
			}
			got, err := op.observer(ctx)
			if err != ErrRecoveryRequired || !reflect.DeepEqual(got, modernRestartObserver{}) || calls != wantCalls || op.used.Load() {
				t.Fatalf("observer rejection error=%v, awaits=%d, used=%t", err, calls, op.used.Load())
			}
		})
	}
}
