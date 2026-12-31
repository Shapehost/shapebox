//go:build integration

package machines_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeSettlementReadbackHTTP(t *testing.T) {
	for _, name := range []string{"disabled", "unreported", "other_install", "other_key", "other_node", "retained"} {
		t.Run(name, func(t *testing.T) {
			f, terminal := machines.NewUpgradeReadbackFixture(t, name != "unreported")
			node := f.Request.Node()
			head := f.Evidence.Head
			cfg := config.Config{
				Listen: "127.0.0.1:443", ExternalOrigin: "https://example.test",
				DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key",
			}
			svc := auth.NewService(f.DB)
			handler := func(nodes *enrollment.Store, store *machines.Store) http.Handler {
				t.Helper()
				h, err := httpapi.NewWithMachines(svc, cfg, nodes, store)
				if err != nil {
					t.Fatal(err)
				}
				return h
			}
			nodes, store := enrollment.NewStore(f.DB, nil), machines.NewStore(f.DB)
			h := handler(nodes, store)
			if _, err := httpapi.EnableUpgradeHeartbeatReviews(h); err != nil {
				t.Fatal(err)
			}
			enable := httpapi.EnableUpgradeSettlementReadback
			id, install, key := node, head.InstallSHA256, head.PublicKey
			switch name {
			case "other_install":
				install = strings.Repeat("c", 64)
			case "other_key":
				key = base64.RawURLEncoding.EncodeToString(f.Request.Forward.Certificate[:])
			case "other_node":
				id = strings.Repeat("a", 32)
			case "retained":
				for _, bad := range []http.Handler{nil, handler(nil, store), handler(nodes, nil),
					handler(enrollment.NewStore(new(sql.DB), nil), store), handler(nodes, machines.NewStore(new(sql.DB)))} {
					if !errors.Is(enable(bad, node, install, key), machines.ErrInvalid) {
						t.Fatal("readback accepted a missing or unrelated store")
					}
				}
				if enable(h, "", install, key) == nil || enable(h, node, "", key) == nil || enable(h, node, install, "invalid") == nil {
					t.Fatal("accepted invalid installation pins")
				}
			}
			if name != "disabled" {
				if err := enable(h, id, install, key); err != nil {
					t.Fatal(err)
				}
				if !errors.Is(enable(h, id, strings.Repeat("d", 64), key), machines.ErrConflict) {
					t.Fatal("replaced a registered installation")
				}
			}

			cas := x509.NewCertPool()
			if !cas.AppendCertsFromPEM(f.NodeCA) {
				t.Fatal("missing node CA")
			}
			server := httptest.NewUnstartedServer(h)
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientCAs: cas, ClientAuth: tls.VerifyClientCertIfGiven}
			server.StartTLS()
			defer server.Close()
			tr := server.Client().Transport.(*http.Transport).Clone()
			tr.TLSClientConfig.Certificates = []tls.Certificate{f.NodeTLS}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr}
			post := func(c *http.Client, seq int64, caps string, status int, confirmed bool) {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				raw := fmt.Sprintf(`{"sequence":%d,"capabilities":%s}`, seq, caps)
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/nodes/heartbeat", strings.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				req.Host = "example.test"
				req.Header.Set("Content-Type", "application/json")
				resp, err := c.Do(req)
				if err != nil {
					t.Fatal("heartbeat", err)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
				var fields map[string]json.RawMessage
				if err != nil || resp.StatusCode != status || json.Unmarshal(body, &fields) != nil {
					t.Fatal("heartbeat status or body", resp.StatusCode, status, err)
				}
				if status == http.StatusOK {
					var got enrollment.Node
					if json.Unmarshal(body, &got) != nil || got.ID != node || got.Sequence != seq || got.LastHeartbeat == nil || len(got.Capabilities) == 0 {
						t.Fatal("ordinary inventory response lost")
					}
				}
				value, present := fields["service_upgrade_settlement"]
				if present != confirmed {
					t.Fatal("unexpected settlement field", seq, present)
				}
				// Check the node's decoder against the actual bytes returned
				// over mTLS, including successful liveness without settlement.
				want := upgradegrant.SettlementAck{Node: node, Report: terminal}
				if want.MatchesHeartbeat(body, seq, f.Request.Forward.Generation) != confirmed {
					t.Fatal("settlement comparison disagrees with control plane", seq)
				}
				if present {
					report, ok := upgradegrant.ParseTerminal(value)
					if !ok || report != terminal {
						t.Fatal("wrong retained terminal fields")
					}
				}
			}
			report, err := json.Marshal(terminal)
			if err != nil {
				t.Fatal(err)
			}
			prefix := `{"host_generation_sha256":"` + f.Request.Forward.Generation + `","service_upgrade":`
			caps := prefix + string(report) + "}"
			seq := f.Sequence
			post(server.Client(), seq, caps, http.StatusUnauthorized, false)
			post(client, seq, caps, http.StatusOK, name == "retained")
			post(client, seq, caps, http.StatusConflict, false)
			if name == "retained" {
				post(client, seq+1, strings.Replace(caps, terminal.Plan, strings.Repeat("f", 64), 1), http.StatusOK, false)
				post(client, seq+2, strings.Replace(caps, "service_upgrade", "service-upgrade", 1), http.StatusOK, false)
				post(client, seq+3, `{"service_upgrade":null,`+caps[1:], http.StatusBadRequest, false)
				pending, err := json.Marshal(terminal.Pending())
				if err != nil {
					t.Fatal(err)
				}
				post(client, seq+3, prefix+string(pending)+"}", http.StatusOK, false)
				// Lock only the optional reader's issuer head. Liveness must
				// return while the writer still owns the conflicting lock.
				writer, err := f.DB.BeginTx(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer writer.Rollback()
				var locked int
				if err := writer.QueryRowContext(t.Context(), "SELECT sequence FROM node_upgrade_heads WHERE node_id=$1 FOR UPDATE", node).Scan(&locked); err != nil || locked != head.Sequence {
					t.Fatal("issuer head not locked", err)
				}
				post(client, seq+4, caps, http.StatusOK, false)
				if err := writer.Rollback(); err != nil {
					t.Fatal(err)
				}
				post(client, seq+5, caps, http.StatusOK, true)
				if _, err := f.DB.ExecContext(t.Context(), "UPDATE node_certificates SET status='retired' WHERE node_id=$1", node); err != nil {
					t.Fatal(err)
				}
				post(client, seq+6, caps, http.StatusForbidden, false)
			}
			var events int
			var recorded bool
			err = f.DB.QueryRowContext(t.Context(), `SELECT o.reported_at IS NOT NULL,
 (SELECT count(*) FROM audit_events WHERE action='node.upgrade.reported' AND target_id=$1)
 FROM node_upgrade_outcomes o WHERE o.node_id=$1 AND o.sequence=1`, node).Scan(&recorded, &events)
			if err != nil || recorded != (name != "unreported") || recorded && events != 1 || !recorded && events != 0 {
				t.Fatal("readback changed settlement or audit count", err)
			}
		})
	}
}
