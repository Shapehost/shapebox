//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// NewUpgradeProcessFixture prepares a real client identity before issuance.
// The caller submits the heartbeat over mTLS. No store callback is installed.
func NewUpgradeProcessFixture(t *testing.T, direction string) UpgradeHTTPFixture {
	t.Helper()
	var fixture UpgradeHTTPFixture
	f := upgradeSettlementWithCert(t, 20*time.Minute, fixture.enrollProcessNode)
	e, request, invocation, caps := heartbeatSourceFixture(t, f, direction)
	fixture.DB, fixture.Evidence, fixture.Request, fixture.Invocation = f.db, e, request, invocation
	fixture.Sequence = f.review.LastSequence + 1
	body, err := json.Marshal(struct {
		Sequence     int64           `json:"sequence"`
		Capabilities json.RawMessage `json:"capabilities"`
	}{fixture.Sequence, caps})
	if err != nil {
		t.Fatal(err)
	}
	fixture.HeartbeatBody = body
	return fixture
}

func (fixture *UpgradeHTTPFixture) enrollProcessNode(t *testing.T, db *sql.DB, ctx context.Context, node string) *x509.Certificate {
	t.Helper()
	identity := enrollProcessIdentity(t, db, ctx, node)
	fixture.NodeCA, fixture.NodeCAKey, fixture.NodeTLS = identity.ca, identity.caKey, identity.pair
	return identity.pair.Leaf
}

type processIdentity struct {
	ca, caKey []byte
	pair      tls.Certificate
}

func enrollProcessIdentity(t *testing.T, db *sql.DB, ctx context.Context, node string) processIdentity {
	t.Helper()
	ca, caKey, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.NewIssuer(ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, request, err := nodepki.GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := nodepki.ParseCSR(request)
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := issuer.Issue(csr, node, "lab")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pair.Leaf = leaf
	block, _ := pem.Decode(ca)
	if block == nil {
		t.Fatal("invalid node CA")
	}
	caHash := sha256.Sum256(block.Bytes)
	hash := sha256.Sum256(leaf.Raw)
	if _, err := db.ExecContext(ctx, `UPDATE nodes SET cert_fingerprint=$2,cert_serial=$3,
 cert_not_before=$4,cert_not_after=$5 WHERE id=$1`, node, hash[:], leaf.SerialNumber.String(), leaf.NotBefore, leaf.NotAfter); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO node_certificates
 (fingerprint,node_id,serial,certificate_pem,not_before,not_after,status,issuer_sha256)
 VALUES($1,$2,$3,$4,$5,$6,'active',$7)`, hash[:], node, leaf.SerialNumber.String(), cert, leaf.NotBefore, leaf.NotAfter, caHash[:]); err != nil {
		t.Fatal(err)
	}
	return processIdentity{ca, caKey, pair}
}

// Seed an enrolled node and, optionally, the real receipt transaction
// before starting the HTTP server. The handler never sees a reviewer.
func NewUpgradeReadbackFixture(t *testing.T, reported bool) (UpgradeHTTPFixture, upgradegrant.Terminal) {
	t.Helper()
	var fixture UpgradeHTTPFixture
	f := upgradeSettlementWithCert(t, 20*time.Minute, fixture.enrollProcessNode)
	fixture.DB = f.db
	fixture.Evidence, fixture.Request, _, _ = heartbeatSourceFixture(t, f, "forward")
	f.heartbeat(t, f.review.Generation)
	if reported {
		if err := f.settle(); err != nil {
			t.Fatal("seed retained settlement", err)
		}
	}
	fixture.Sequence = f.review.LastSequence + 1
	return fixture, upgradegrant.Terminal(f.review.Report)
}
