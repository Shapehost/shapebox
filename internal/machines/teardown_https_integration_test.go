//go:build integration && (linux || darwin)

package machines_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

func TestTeardownHTTPSApprovals(t *testing.T) {
	for _, history := range []string{"ordinary assignment", "authorized"} {
		t.Run(history, func(t *testing.T) {
			machines.RunTeardownSessionFixture(t, history, teardownHTTPSLogin(t))
		})
	}
}

func TestTeardownJointHTTPSQualifiedInventory(t *testing.T) {
	// The joint runner checks for the isolated Linux child before login.
	machines.RunTeardownJointHTTPSQualifiedInventory(t, teardownHTTPSLogin(t))
}

func TestTeardownJointHTTPSLockedInventory(t *testing.T) {
	machines.RunTeardownJointHTTPSLockedInventory(t, teardownHTTPSLogin(t))
}

// Each run gets two fresh clients, administrator sessions and delivery
// acknowledgements. Only the issuer test process handles login material.
func teardownHTTPSLogin(t *testing.T) func(ctx context.Context, db *sql.DB, actors [2]string, keys [2]ed25519.PrivateKey) (auth.Principal, [2]machines.TeardownFixtureDelivery, machines.TeardownSessionCollector) {
	t.Helper()
	return func(ctx context.Context, db *sql.DB, actors [2]string, keys [2]ed25519.PrivateKey) (auth.Principal, [2]machines.TeardownFixtureDelivery, machines.TeardownSessionCollector) {
		svc := auth.NewService(db)
		server := httptest.NewUnstartedServer(nil)
		t.Cleanup(server.Close)
		address := server.Listener.Addr().String()
		cfg := config.Config{Listen: address, ExternalOrigin: "https://" + address, DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key", AuthenticationPolicy: &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600}}
		handler, err := httpapi.NewWithMachines(svc, cfg, nil, machines.NewStore(db))
		if err != nil {
			t.Fatal(err)
		}
		var clients [2]*userclient.Client
		var pins [2]string
		var recipients [2]machines.TeardownFixtureDelivery
		for i := range recipients {
			recipients[i] = func(step context.Context, message machines.TeardownFixtureCommitment) (machines.TeardownFixtureCommitment, error) {
				key := [32]byte(keys[i].Public().(ed25519.PublicKey))
				if step.Err() != nil || clients[i] == nil || pins[i] != "" || message.Actor != actors[i] ||
					message.Key != key || len(message.Digest) != 64 {
					t.Fatal("missing, substituted or repeated administrator commitment", i)
				}
				receipt, err := machines.DeliverTeardownFixtureCommitment(t, step, actors[i], key, message)
				if err != nil || receipt != message {
					t.Fatal("administrator commitment delivery failed", i)
				}
				pins[i] = receipt.Digest
				return receipt, nil
			}
		}
		review := func(step context.Context, statement []byte) error {
			sum := sha256.Sum256(statement)
			if pins[0] != hex.EncodeToString(sum[:]) || pins[1] != pins[0] {
				t.Fatal("HTTPS offer differed from an administrator's precommitted digest")
			}
			for _, i := range []int{1, 0} {
				pin := pins[i]
				key := [32]byte(keys[i].Public().(ed25519.PublicKey))
				var signature []byte
				sign := func(ctx context.Context, reviewed []byte) ([]byte, error) {
					if ctx.Err() != nil || signature != nil || !bytes.Equal(reviewed, statement) {
						t.Fatal("unexpected signing request")
					}
					signature = ed25519.Sign(keys[i], reviewed)
					if i == 1 && clients[0].SubmitTeardownApproval(ctx, pin, signature) == nil {
						t.Fatal("accepted other administrator signature")
					}
					return signature, nil
				}
				wrong := "0" + pin[1:]
				if wrong == pin {
					wrong = "1" + pin[1:]
				}
				if err := clients[i].ApproveTeardownExport(step, statement, wrong, key, sign); err == nil || signature != nil {
					t.Fatal("unreviewed digest reached signer")
				}
				if err := clients[i].ApproveTeardownExport(step, statement, pin, [32]byte(keys[1-i].Public().(ed25519.PublicKey)), sign); err == nil || signature != nil {
					t.Fatal("other administrator key reached signer")
				}
				if err := clients[i].ApproveTeardownExport(step, statement, pin, key, sign); err != nil {
					t.Fatalf("administrator %d: %v", i, err)
				}
				if len(signature) != ed25519.SignatureSize {
					t.Fatal("approval skipped signing")
				}
				if clients[i].SubmitTeardownApproval(step, pin, signature) == nil {
					t.Fatal("accepted duplicate")
				}
			}
			return nil
		}
		collector, err := httpapi.EnableTeardownApprovals(handler, review)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := httpapi.EnableTeardownApprovals(handler, review); err == nil {
			t.Fatal("replaced approval handler")
		}
		server.Config.Handler = handler
		server.StartTLS()
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		ca := filepath.Join(dir, "server.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		for i, actor := range actors {
			var email string
			if err := db.QueryRowContext(ctx, "SELECT email FROM auth_users WHERE id=$1", actor).Scan(&email); err != nil {
				t.Fatal(err)
			}
			password := rand.Text()
			if _, err := svc.RecoverLocalAdministrator(ctx, email, password); err != nil {
				t.Fatal(err)
			}
			client, err := userclient.Open(userclient.Config{Origin: server.URL, CAFile: ca, StateDirectory: filepath.Join(dir, actor)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			if err := client.Login(ctx, email, password); err != nil {
				t.Fatal(err)
			}
			clients[i] = client
		}
		// Establish the requester from the audited login, never a submitted ID.
		var p auth.Principal
		err = db.QueryRowContext(ctx, `SELECT u.id,u.platform_admin,s.id,s.expires_at FROM auth_users u
 JOIN auth_sessions s ON s.user_id=u.id JOIN audit_events e ON e.auth_session_id=s.id AND e.actor_id=u.id
 WHERE e.action='auth.login' AND u.id=$1 AND s.revoked_at IS NULL`, actors[0]).Scan(&p.User.ID, &p.User.PlatformAdmin, &p.SessionID, &p.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		return p, recipients, collector
	}
}
