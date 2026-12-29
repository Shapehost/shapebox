package nodeclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
)

func TestDamageRecoveryAuthority(t *testing.T) {
	cmd := damageStopFixture(t).Command
	id := cmd.Candidate.Identity
	m := cmd.Candidate.Fence.Command.Resume().Manifest
	hash := cmd.SHA256()
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	var polls, grants atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Error("invalid request")
			return
		}
		switch r.URL.Path {
		case "/v1/nodes/checkpoints/damage-recovery-next":
			d := &machines.DamageRecoveryDelivery{OperationID: id.OperationID, Command: &cmd}
			switch polls.Add(1) {
			case 1:
				d.Command = nil
			case 2:
				if req["after"] != id.OperationID {
					t.Error("cursor")
				}
			case 3:
				d = nil
			case 4:
				d.OperationID = strings.Repeat("3", 32)
			}
			json.NewEncoder(w).Encode(map[string]any{"recovery": d})
		case "/v1/nodes/checkpoints/damage-recovery-authorize":
			if len(req) != 4 || req["operation_id"] != id.OperationID || req["checkpoint_id"] != m.CheckpointID || req["command_sha256"] != hash {
				t.Error("foreign challenge")
				return
			}
			now := time.Now().UTC()
			g, e := signer.SignDamageRecovery(hash, m.Source.NodeID, id.NodeGenerationSHA256, id.OperationID, req["damage_challenge"], now, now.Add(executiongrant.CheckpointMaxLifetime))
			if e != nil {
				t.Error(e)
				return
			}
			switch grants.Add(1) {
			case 1:
				g.Payload.CommandSHA256 = cmd.MachineCommandSHA256
			case 2:
				g.Payload.NodeGenerationSHA256 = strings.Repeat("0", 64)
			case 3:
				g.Payload.Scope = executiongrant.CheckpointDamageFenceScope
			case 4:
				g.Payload.ExpiresAt = g.Payload.ExpiresAt.Add(time.Second)
			case 5:
				g.Payload.StopOperationID = id.OperationID
			case 6:
				g.Payload.IssuedAt = cmd.Candidate.IssuedAt.Add(-time.Minute)
			case 7:
				g.Signature = ""
			case 8:
				g.Payload.DamageChallenge = "prepare:" + strings.Repeat("a", 32)
			}
			json.NewEncoder(w).Encode(map[string]any{"grant": g})
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	}))
	ca, caKey, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.LoadIssuer(ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	private, requestPEM, err := nodepki.GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := nodepki.ParseCSR(requestPEM)
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := issuer.Issue(csr, commandTestNode, "lab")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	c := &Client{cfg: Config{ServerURL: server.URL}, rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), state: state{NodeID: commandTestNode, CertificatePEM: cert, KeyPEM: private}}
	ctx := t.Context()
	after, item, err := c.nextDamageRecovery(ctx, "")
	if err != nil || after != id.OperationID || item != nil {
		t.Fatal("held", err)
	}
	if _, item, err := c.nextDamageRecovery(ctx, after); err == nil || item != nil {
		t.Fatal("repeated cursor")
	}
	if next, item, err := c.nextDamageRecovery(ctx, after); err != nil || item != nil || next != "" {
		t.Fatal("wrap", err)
	}
	if _, item, err := c.nextDamageRecovery(ctx, ""); err == nil || item != nil {
		t.Fatal("foreign operation")
	}
	_, item, err = c.nextDamageRecovery(ctx, "")
	if err != nil || item == nil || item.SHA256() != hash {
		t.Fatal("delivery", err)
	}
	authorize := c.damageGrantRequester(*item)
	if _, err = authorize(ctx, id.OperationID, hash, ""); err == nil {
		t.Fatal("missing challenge")
	}
	request := func(ctx context.Context, id, hash string) (executiongrant.Grant, error) {
		return authorize(ctx, id, hash, "boot:"+strings.Repeat("b", 32))
	}
	if _, err = request(ctx, id.OperationID, cmd.MachineCommandSHA256); err == nil {
		t.Fatal("machine digest")
	}
	if _, err = request(ctx, id.AssignmentID, hash); err == nil || grants.Load() != 0 {
		t.Fatal("foreign request reached signer")
	}
	for i := 1; i <= 10; i++ {
		g, e := request(ctx, id.OperationID, hash)
		if i < 9 {
			if e == nil || g != (executiongrant.Grant{}) {
				t.Fatal("unbound grant", i)
			}
		} else if e != nil || item.VerifyGrant(signer.PublicKey(), m.Source.NodeID, id.NodeGenerationSHA256, g, time.Now()) != nil {
			t.Fatal("grant", i, e)
		}
	}
	if grants.Load() != 10 {
		t.Fatal("reused grant")
	}
}
