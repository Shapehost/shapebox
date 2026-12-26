package cprecovery

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Section 7 of the CA replacement runbook. The receipt pins the only
// verify-only slot through both switches. Keep a receipt-issued test node
// active to distinguish that trust from the displaced issuer's rejection.
func scheduledCASwitch(t *testing.T, binary string, fresh restoreTarget, db *sql.DB, source, original scheduledSourceNode, floor int, warning string) {
	t.Helper()
	successor := func() restoreTarget {
		t.Helper()
		next := fresh
		dir := privateDir(t)
		next.configPath = filepath.Join(dir, "server.json")
		next.cfg.NodeCACertFile = filepath.Join(dir, "ca.pem")
		next.cfg.NodeCAKeyFile = filepath.Join(dir, "ca.key")
		next.cfg.NodeCAVerifyCertFiles = []string{fresh.cfg.NodeCACertFile}
		cert, key, err := nodepki.GenerateCA()
		if err != nil {
			t.Fatal(err)
		}
		writeSecret(t, next.cfg.NodeCACertFile, cert)
		writeSecret(t, next.cfg.NodeCAKeyFile, key)
		return next
	}
	first, second := successor(), successor()
	t.Run("source_verify", func(t *testing.T) {
		sourceFile := filepath.Join(privateDir(t), "source.pem")
		writeSecret(t, sourceFile, source.identity.CAPEM)
		bad := fresh.cfg
		bad.NodeCAVerifyCertFiles = []string{sourceFile}
		refuseScheduledStartup(t, binary, bad, warning+keyRefusal)
	})
	var displaced scheduledSourceNode
	if !t.Run("first", func(t *testing.T) {
		cfg, roots, now := prepareScheduledStartup(t, first)
		probeScheduledStartup(t, binary, first.configPath, cfg, roots, now, floor, func(ctx context.Context, client *http.Client, transport *http.Transport) {
			displaced = scheduledCAProbe(t, ctx, db, source, original, cfg, client, transport, 2)
		})
	}) || displaced.identity.NodeID == "" {
		return
	}

	// Evacuating a real host precedes revocation. This disposable node
	// has no capacity or workloads and only the enrollment credential.
	if err := enrollment.NewStore(db, nil).Revoke(t.Context(), "admin", displaced.identity.NodeID); err != nil {
		t.Fatal("revoke first successor node", err)
	}
	t.Run("displaced_receipt", func(t *testing.T) {
		bad := second.cfg
		bad.NodeCAVerifyCertFiles = []string{first.cfg.NodeCACertFile}
		refuseScheduledStartup(t, binary, bad, warning+keyRefusal)
	})
	var active scheduledSourceNode
	if !t.Run("second", func(t *testing.T) {
		cfg, roots, now := prepareScheduledStartup(t, second)
		probeScheduledStartup(t, binary, second.configPath, cfg, roots, now, floor, func(ctx context.Context, client *http.Client, transport *http.Transport) {
			scheduledIssuerRefusal(t, ctx, cfg, transport, displaced)
			active = scheduledCAProbe(t, ctx, db, source, original, cfg, client, transport, 3)
			var revoked bool
			if err := db.QueryRowContext(ctx, `SELECT state='Revoked' AND revoked_at IS NOT NULL AND last_sequence=1 FROM nodes WHERE id=$1`, displaced.identity.NodeID).Scan(&revoked); err != nil || !revoked {
				t.Fatal("displaced node changed after refusal", err)
			}
		})
	}) || active.identity.NodeID == "" {
		return
	}
	if !t.Run("retirement", func(t *testing.T) {
		id := func(n scheduledSourceNode) nodepki.CAIdentity {
			cert, err := nodepki.ParseCA(n.identity.CAPEM)
			if err != nil {
				t.Fatal(err)
			}
			identity, err := nodepki.IdentityOf(cert)
			if err != nil {
				t.Fatal(err)
			}
			return identity
		}
		store := enrollment.NewStore(db, nil)
		store.SetNodeCATrust(enrollment.NodeCATrust{Active: id(active), VerifyOnly: []nodepki.CAIdentity{id(original)}})
		if _, err := store.RetireNodeCA(t.Context(), "admin", original.identity.CAPEM); !errors.Is(err, enrollment.ErrNodeCAStillLoaded) {
			t.Fatal("receipt CA retirement", err)
		}
		for range 2 {
			if _, err := store.RetireNodeCA(t.Context(), "admin", displaced.identity.CAPEM); err != nil {
				t.Fatal("displaced CA retirement", err)
			}
		}
		retired, err := enrollment.RetiredNodeCAKeys(t.Context(), db, []nodepki.CAIdentity{id(original), id(displaced), id(active)})
		if err != nil || len(retired) != 1 || retired[0] != id(displaced) {
			t.Fatal("unexpected retirement inventory", err)
		}
		refuseScheduledStartup(t, binary, first.cfg, warning+"control plane failed: node CA configuration names a retired node CA as the active CA (node_ca_cert_file); a retired CA is never loaded again\n")
		bad := fresh.cfg
		bad.NodeCAVerifyCertFiles = []string{first.cfg.NodeCACertFile}
		refuseScheduledStartup(t, binary, bad, warning+"control plane failed: node CA configuration names a retired node CA as verify-only (node_ca_verify_cert_files); a retired CA is never loaded again\n")
	}) {
		return
	}
	t.Run("restart", func(t *testing.T) {
		cfg, roots, now := prepareScheduledStartup(t, second)
		probeScheduledStartup(t, binary, second.configPath, cfg, roots, now, floor, func(ctx context.Context, _ *http.Client, transport *http.Transport) {
			scheduledIssuerRefusal(t, ctx, cfg, transport, displaced)
			scheduledIssuerRefusal(t, ctx, cfg, transport, source)
			for _, probe := range []struct {
				node     scheduledSourceNode
				sequence int64
			}{{original, 4}, {active, 2}} {
				if err := scheduledHeartbeat(t, ctx, cfg, transport, probe.node, probe.sequence); err != nil {
					t.Fatal("heartbeat after retirement", err)
				}
				checkScheduledIssuer(t, ctx, db, probe.node, probe.sequence)
			}
		})
	})
}
