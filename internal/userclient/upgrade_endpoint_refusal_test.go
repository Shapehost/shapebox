//go:build linux || darwin

package userclient

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Accept and immediately drop any connection. The controls prove each valid
// configuration reaches the installer. A rejected preflight must not even
// begin TLS to either endpoint, regardless of the eventual error.
func refusalEndpoint(t *testing.T, host, protocol string) (UpgradeEndpoint, func() bool) {
	t.Helper()
	local, remote := exchangeTLS(t, host, protocol)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	connected := make(chan bool, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conn.Close()
		}
		connected <- err == nil
	}()
	return UpgradeEndpoint{Address: listener.Addr().String(), ServerName: host, Roots: local.RootCAs, Identity: local.Certificates[0], Peer: sha256.Sum256(remote.Certificates[0].Certificate[0])}, func() bool { listener.Close(); return <-connected }
}

func TestUpgradeEndpointRefusal(t *testing.T) {
	for _, name := range []string{
		"observer_both", "observer_installer", "observer_custodian", "observer_enrollment", "forward_remote", "rollback_control", "forward_control", "nil_roots", "empty_roots", "bad_name", "empty_address", "empty_pin", "bad_leaf", "missing_key", "wrong_key", "short_key", "nil_key_pointer", "short_key_pointer", "server_eku",
		"custody_roots", "custody_pin", "custody_key", "same_peer", "same_local", "cross_peer", "cross_local", "self_peer", "custody_self",
		"node_installer", "node_operator", "node_custodian", "node_publisher",
		"archive_missing", "archive_closed", "archive_unsafe", "archive_existing", "archive_dangling", "observe_missing",
		"logged_out", "expired_session", "demoted", "stale_csrf", "wrong_user", "origin", "invalid_review", "ambiguous", "missing_review", "expired", "future", "canceled",
		"forward_archive", "forward_observer", "forward_custodian", "forward_enrolled", "forward_future",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var demote int32
			if name == "demoted" {
				demote = 1
			}
			c, sessions := coordinatorClient(t, demote)
			installer, installerConnected := refusalEndpoint(t, "installer.test", upgradegrant.OperatorALPN)
			custodian, custodyConnected := refusalEndpoint(t, "custodian.test", upgradegrant.CustodyALPN)
			operatorPin := sha256.Sum256(installer.Identity.Certificate[0])
			publisherPin := sha256.Sum256(custodian.Identity.Certificate[0])
			path := privateDir(t)
			dir, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			cfg := UpgradeOperatorConfig{Installer: installer, Custodian: custodian, Archive: dir, Observe: func(context.Context) (string, error) {
				t.Fatal("read invocation before a registered restart")
				return "", errCoordinator
			}}
			f := coordinatorFixture()
			rollback := upgradegrant.RollbackHeartbeatRegistration{
				Node: f.Node, Certificate: f.Certificate, Expires: f.Expires, Sequence: f.Sequence, Generation: f.Generation, SourceGeneration: f.SourceGeneration,
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: strings.Repeat("7", 64), PlanSHA256: f.Pending.Plan, AuthorizationSHA256: f.Pending.Authorization},
				IssuerHeadSHA256: strings.Repeat("8", 64), RollbackIntentSHA256: strings.Repeat("9", 64), Intent: f.Intent, RollbackIntent: f.Intent.Add(time.Second),
			}
			reviewed := upgradegrant.CoordinationRegistration{Rollback: &rollback}
			if !reviewed.Valid() || !f.Valid() {
				t.Fatal("invalid review fixture")
			}
			if strings.HasPrefix(name, "forward_") {
				reviewed = upgradegrant.CoordinationRegistration{Forward: &f}
				if name != "forward_archive" {
					cfg.Archive = nil
				}
				if name != "forward_custodian" {
					cfg.Custodian = UpgradeEndpoint{}
				}
				if name != "forward_observer" {
					cfg.Observe = nil
				}
			}
			entry := filepath.Join(path, f.Pending.Plan+".confirmation")
			switch name {
			case "observer_both", "observer_installer", "observer_custodian", "observer_enrollment", "forward_remote":
				observer, contacted := refusalEndpoint(t, "observer.test", upgradegrant.ObservationALPN)
				defer func() {
					if contacted() {
						t.Error("unexpected observer contact")
					}
				}()
				cfg.Observer = observer
				if name != "observer_both" {
					cfg.Observe = nil
				}
				switch name {
				case "observer_installer":
					cfg.Observer.Peer = installer.Peer
				case "observer_custodian":
					cfg.Observer.Identity = custodian.Identity
				case "observer_enrollment":
					rollback.Certificate = observer.Peer
				}
			case "nil_roots":
				cfg.Installer.Roots = nil
			case "empty_roots":
				cfg.Installer.Roots = x509.NewCertPool()
			case "bad_name":
				cfg.Installer.ServerName = "https://installer.test/"
			case "empty_address":
				cfg.Installer.Address = ""
			case "empty_pin":
				cfg.Installer.Peer = [32]byte{}
			case "bad_leaf":
				cfg.Installer.Identity.Certificate = [][]byte{{1}}
			case "missing_key":
				cfg.Installer.Identity.PrivateKey = nil
			case "wrong_key":
				cfg.Installer.Identity.PrivateKey = custodian.Identity.PrivateKey
			case "short_key":
				cfg.Installer.Identity.PrivateKey = ed25519.PrivateKey{1}
			case "nil_key_pointer":
				cfg.Installer.Identity.PrivateKey = (*ed25519.PrivateKey)(nil)
			case "short_key_pointer":
				cfg.Installer.Identity.PrivateKey = &ed25519.PrivateKey{1}
			case "server_eku":
				_, server := exchangeTLS(t, "server.test", upgradegrant.OperatorALPN)
				cfg.Installer.Identity = server.Certificates[0]
			case "custody_roots":
				cfg.Custodian.Roots = nil
			case "custody_pin":
				cfg.Custodian.Peer = [32]byte{}
			case "custody_key":
				cfg.Custodian.Identity.PrivateKey = nil
			case "same_peer":
				cfg.Custodian.Peer = installer.Peer
			case "same_local":
				cfg.Custodian.Identity = installer.Identity
			case "cross_peer":
				cfg.Custodian.Peer = operatorPin
			case "cross_local":
				cfg.Installer.Peer = publisherPin
			case "self_peer":
				cfg.Installer.Peer = operatorPin
			case "custody_self":
				cfg.Custodian.Peer = publisherPin
			case "node_installer":
				rollback.Certificate = installer.Peer
			case "node_operator":
				rollback.Certificate = operatorPin
			case "node_custodian":
				rollback.Certificate = custodian.Peer
			case "node_publisher":
				rollback.Certificate = publisherPin
			case "archive_missing":
				cfg.Archive = nil
			case "archive_closed":
				err = dir.Close()
			case "archive_unsafe":
				err = os.Chmod(path, 0755)
			case "archive_existing":
				err = os.WriteFile(entry, []byte("existing"), 0600)
			case "archive_dangling":
				err = os.Symlink("missing", entry)
			case "observe_missing":
				cfg.Observe = nil
			case "logged_out":
				c.session.Cookie = ""
			case "expired_session":
				c.session.ExpiresAt = time.Now().Add(-time.Minute)
			case "stale_csrf":
				c.session.CSRF = "changed"
			case "wrong_user":
				c.session.UserID = "other"
			case "origin":
				c.session.Origin = "https://other.test"
			case "invalid_review":
				rollback.Sequence = 0
			case "ambiguous":
				reviewed.Forward = &f
			case "missing_review":
				reviewed.Rollback = nil
			case "expired":
				rollback.Expires = time.Now().Add(-10 * time.Second).UTC().Truncate(time.Second)
			case "future":
				rollback.RollbackIntent = time.Now().Add(time.Minute).UTC()
			case "canceled":
				cancel()
			case "forward_enrolled":
				f.Certificate = installer.Peer
			case "forward_future":
				f.Intent = time.Now().Add(time.Minute).UTC()
			}
			if err != nil {
				t.Fatal(err)
			}
			err = c.RunUpgradeOperator(ctx, reviewed, cfg)
			contactedInstaller, contactedCustody := installerConnected(), custodyConnected()
			if err != errCoordinator || contactedCustody || ctx.Err() == context.DeadlineExceeded {
				t.Fatal("unexpected refusal or attempted custody contact", err, contactedCustody)
			}
			control := name == "rollback_control" || name == "forward_control"
			if contactedInstaller != control {
				t.Fatal("unexpected installer contact", contactedInstaller)
			}
			if (control || demote != 0 || name == "stale_csrf" || name == "wrong_user") && sessions.Load() == 0 {
				t.Fatal("missing administrator verification")
			}
			if name == "archive_existing" {
				raw, err := os.ReadFile(entry)
				if err != nil || string(raw) != "existing" {
					t.Fatal("existing confirmation changed")
				}
			}
		})
	}
}
