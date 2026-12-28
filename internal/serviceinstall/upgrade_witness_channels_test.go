//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func witnessExchangeFixture(t *testing.T) (UpgradeEndpoint, UpgradeListener) {
	t.Helper()
	client, server := custodyTLSFixture(t)
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return UpgradeEndpoint{
		Address: l.Addr().String(), ServerName: client.ServerName, Roots: client.RootCAs.Clone(),
		Identity: client.Certificates[0], Peer: sha256.Sum256(server.Certificates[0].Certificate[0]),
	}, UpgradeListener{
		Listener: l, Identity: server.Certificates[0], Roots: server.ClientCAs,
		Peer: sha256.Sum256(client.Certificates[0].Certificate[0]),
	}
}
func TestWitnessChannels(t *testing.T) {
	private := func() *os.File {
		t.Helper()
		root := t.TempDir()
		if err := os.Chmod(root, 0700); err != nil {
			t.Fatal(err)
		}
		dir, err := os.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dir.Close() })
		return dir
	}
	_, listener := witnessExchangeFixture(t)
	confirmation, operator := witnessExchangeFixture(t)
	custody, custodian := witnessExchangeFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	r := upgradegrant.RollbackHeartbeatRegistration{
		Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 3,
		Generation: hash([]byte("restored")), SourceGeneration: hash([]byte("source")),
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: hash([]byte("old")), PlanSHA256: hash([]byte("plan")), AuthorizationSHA256: hash([]byte("auth"))},
		IssuerHeadSHA256: hash([]byte("head")), RollbackIntentSHA256: hash([]byte("intent")),
		Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
	}
	base := witnessChannels{
		listener: listener, confirmation: confirmation, custody: custody, enrolled: r.Certificate,
		operatorCustody: [2][32]byte{{2}, {3}}, confirmationCustody: [2][32]byte{{4}, {5}},
		invocationObserver: [2][32]byte{{6}, {7}}, node: r.Node, plan: r.Binding.PlanSHA256, dir: private(),
	}
	for _, role := range []string{"confirmation_custody", "invocation_observer"} {
		t.Run(role, func(t *testing.T) {
			for _, test := range []struct {
				name string
				pin  [32]byte
			}{
				{"missing", [32]byte{}},
				{"enrolled", r.Certificate},
				{"listener", sha256.Sum256(listener.Identity.Certificate[0])},
				{"listener_peer", listener.Peer},
				{"operator_client", base.operatorCustody[0]},
				{"operator_server", base.operatorCustody[1]},
				{"confirmation_client", sha256.Sum256(confirmation.Identity.Certificate[0])},
				{"confirmation_server", confirmation.Peer},
				{"custody_client", sha256.Sum256(custody.Identity.Certificate[0])},
				{"custody_server", custody.Peer},
				{"read_client", base.confirmationCustody[0]},
				{"read_server", base.confirmationCustody[1]},
				{"observer_client", base.invocationObserver[0]},
				{"observer_server", base.invocationObserver[1]},
			} {
				t.Run(test.name, func(t *testing.T) {
					for i := range 2 {
						w := base
						pair := &w.confirmationCustody
						if role == "invocation_observer" {
							pair = &w.invocationObserver
						}
						if pair[i] == test.pin {
							continue
						}
						pair[i] = test.pin
						a, bind, err := w.prepare(t.Context())
						if err != ErrRecoveryRequired || bind != nil || !reflect.ValueOf(a).IsZero() {
							t.Fatalf("released channels with missing or reused pin %d", i)
						}
					}
				})
			}
		})
	}
	for _, name := range []string{
		"no_enrollment", "enrolled_listener", "enrolled_peer", "enrolled_confirmation", "enrolled_custody",
		"no_operator_pin", "operator_reuse", "operator_listener", "operator_confirmation", "operator_custody",
		"listener_confirmation", "listener_custody", "shared_client", "shared_server", "no_listener", "bad_address",
		"no_directory", "bad_node", "bad_plan", "canceled",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			w := base
			switch name {
			case "no_enrollment":
				w.enrolled = [32]byte{}
			case "enrolled_listener":
				w.enrolled = sha256.Sum256(listener.Identity.Certificate[0])
			case "enrolled_peer":
				w.enrolled = listener.Peer
			case "enrolled_confirmation":
				w.enrolled = sha256.Sum256(confirmation.Identity.Certificate[0])
			case "enrolled_custody":
				w.enrolled = custody.Peer
			case "no_operator_pin":
				w.operatorCustody[0] = [32]byte{}
			case "operator_reuse":
				w.operatorCustody[1] = w.operatorCustody[0]
			case "operator_listener":
				w.operatorCustody[0] = listener.Peer
			case "operator_confirmation":
				w.operatorCustody[1] = confirmation.Peer
			case "operator_custody":
				w.operatorCustody[0] = sha256.Sum256(custody.Identity.Certificate[0])
			case "listener_confirmation":
				w.confirmation.Peer = sha256.Sum256(listener.Identity.Certificate[0])
			case "listener_custody":
				w.custody.Peer = listener.Peer
			case "shared_client":
				w.custody.Identity = confirmation.Identity
			case "shared_server":
				w.custody.Peer = confirmation.Peer
			case "no_listener":
				w.listener.Listener = nil
			case "bad_address":
				w.confirmation.Address = ""
			case "no_directory":
				w.dir = nil
			case "bad_node":
				w.node = ""
			case "bad_plan":
				w.plan = ""
			case "canceled":
				cancel()
			}
			a, bind, err := w.prepare(ctx)
			if err == nil || bind != nil || !reflect.ValueOf(a).IsZero() {
				t.Fatal("released channels with invalid scope or reused identities")
			}
		})
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	frozen, _, err := base.freeze(ctx)
	if err != nil {
		t.Fatal(err)
	}
	archive, bind, err := base.prepare(ctx)
	if err != nil || bind == nil || !archive.ready(ctx) || archive.dir != base.dir || archive.node != base.node || archive.plan != base.plan {
		t.Fatal("failed to prepare independent channels", err)
	}
	for _, name := range []string{"wrong_node", "wrong_plan", "wrong_enrollment", "expired", "invalid"} {
		t.Run(name, func(t *testing.T) {
			other := r
			switch name {
			case "wrong_node":
				other.Node = strings.Repeat("b", 32)
			case "wrong_plan":
				other.Binding.PlanSHA256 = hash([]byte("another plan"))
			case "wrong_enrollment":
				other.Certificate = [32]byte{9}
			case "expired":
				other.Expires = now
			case "invalid":
				other.Sequence = 0
			}
			if read, err := bind(other); err == nil || read != nil {
				t.Fatal("released reader for unrelated registration")
			}
		})
	}

	// Change the caller's backing arrays and trust pools before binding.
	// Neither the delayed confirmation reader nor custody may use them.
	for _, e := range []*UpgradeEndpoint{&base.confirmation, &base.custody} {
		e.Identity.Certificate[0][0] ^= 1
		*e.Roots = *x509.NewCertPool()
	}
	base.listener.Identity.Certificate[0][0] ^= 1
	*base.listener.Roots = *x509.NewCertPool()
	if _, _, err := base.freeze(ctx); err == nil {
		t.Fatal("accepted changed listener trust")
	}
	if _, _, err := frozen.freeze(ctx); err != nil {
		t.Fatal("retained mutable channel trust", err)
	}
	read, err := bind(r)
	if err != nil || read == nil {
		t.Fatal("failed to bind reviewed registration", err)
	}
	expected := upgradegrant.RollbackHeartbeatConfirmation{Registration: r, Invocation: strings.Repeat("b", 32), AcceptedAt: now}
	source := OperatorConfirmationArchive{Directory: private(), Node: r.Node, Plan: r.Binding.PlanSHA256}
	pin, err := source.storeForAttempt().store(ctx, expected)
	if err != nil {
		t.Fatal(err)
	}
	source.Current = func(context.Context) (string, error) { return pin, nil }
	done := make(chan error, 1)
	go func() { done <- operator.ServeConfirmation(ctx, r, source) }()
	got, err := read(ctx)
	if serverErr := <-done; serverErr != nil || err != nil || got != expected {
		t.Fatalf("confirmation read client=%v server=%v", err, serverErr)
	}
	remote := private()
	digest := hash([]byte("health"))
	serve := func(publish bool) {
		done <- custodian.ServeWitnessPin(ctx, remote, r.Node, r.Binding.PlanSHA256, publish)
	}
	go serve(true)
	err = archive.publish(ctx, digest)
	if serverErr := <-done; serverErr != nil || err != nil {
		t.Fatalf("witness publication client=%v server=%v", err, serverErr)
	}
	go serve(false)
	current, err := archive.current(ctx)
	if serverErr := <-done; serverErr != nil || err != nil || current != digest {
		t.Fatalf("witness read client=%v server=%v", err, serverErr)
	}
}
