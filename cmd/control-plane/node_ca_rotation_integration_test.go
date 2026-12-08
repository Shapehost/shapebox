//go:build integration

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
)

type startupCA struct {
	issuer *nodepki.Issuer
	pem    []byte
	key    []byte
}

func newStartupCA(t *testing.T) startupCA {
	t.Helper()
	ca, key, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.LoadIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return startupCA{issuer: issuer, pem: ca, key: key}
}

// resigned is the same key under another self-signed certificate.
func (c startupCA) resigned(t *testing.T) startupCA {
	t.Helper()
	block, _ := pem.Decode(c.pem)
	old, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(c.key)
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer := key.(crypto.Signer)
	tmpl := &x509.Certificate{SerialNumber: new(big.Int).Add(old.SerialNumber, big.NewInt(7)), Subject: old.Subject, NotBefore: old.NotBefore, NotAfter: old.NotAfter.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: old.KeyUsage}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	issuer, err := nodepki.LoadIssuer(out, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return startupCA{issuer: issuer, pem: out, key: c.key}
}

// The control plane refuses to start when its active or verify-only node CA
// has a key the rotation state retired, whatever certificate carries it
// (design §2.5 "The CP side").
func TestStartupRefusesRetiredNodeCAInEitherSlot(t *testing.T) {
	db, ctx := metricsDatabase(t)
	c1, c2, c3 := newStartupCA(t), newStartupCA(t), newStartupCA(t)
	trust := func(active startupCA, verify ...startupCA) *nodepki.TrustSet {
		var pems [][]byte
		for _, v := range verify {
			pems = append(pems, v.pem)
		}
		s, err := nodepki.NewTrustSet(active.issuer, pems)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	got, phase, err := nodeCARotationStartup(ctx, db, trust(c1, c2))
	if err != nil || phase != enrollment.NodeCAPhaseSteady || len(got.VerifyOnly) != 1 {
		t.Fatalf("clean startup %+v %q %v", got, phase, err)
	}
	ids, _, err := trust(c2).Identities()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO node_ca_retired(spki_sha256,ca_sha256,retired_at,retired_by,generation) VALUES($1,$2,clock_timestamp(),'admin',1)`, ids.SPKISHA256[:], ids.CertSHA256[:]); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		trust *nodepki.TrustSet
		want  error
	}{
		"active":                {trust(c2), errRetiredActiveNodeCA},
		"active re-signed":      {trust(c2.resigned(t)), errRetiredActiveNodeCA},
		"active and verify":     {trust(c2, c1), errRetiredActiveNodeCA},
		"verify-only":           {trust(c1, c2), errRetiredVerifyOnlyNodeCA},
		"verify-only re-signed": {trust(c3, c2.resigned(t)), errRetiredVerifyOnlyNodeCA},
	} {
		if _, _, err := nodeCARotationStartup(ctx, db, c.trust); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if _, phase, err = nodeCARotationStartup(ctx, db, trust(c1, c3)); err != nil || phase != enrollment.NodeCAPhaseSteady {
		t.Fatalf("unrelated CAs refused: %q %v", phase, err)
	}
	if _, err = db.ExecContext(ctx, `DROP TABLE node_ca_rotation`); err != nil {
		t.Fatal(err)
	}
	if _, _, err = nodeCARotationStartup(ctx, db, trust(c1)); !errors.Is(err, errNodeCARotationState) {
		t.Fatalf("unreadable state: %v", err)
	}
}

// OPS-05 K3 (design §2.7): while staged the control plane starts only with
// the rotation's source CA active; the swapped configuration (successor
// active) needs the recorded cut-over, after which either may be active.
func TestStartupFollowsNodeCARotationPhase(t *testing.T) {
	db, ctx := metricsDatabase(t)
	c1, c2, c3 := newStartupCA(t), newStartupCA(t), newStartupCA(t)
	trust := func(active startupCA, verify ...startupCA) *nodepki.TrustSet {
		var pems [][]byte
		for _, v := range verify {
			pems = append(pems, v.pem)
		}
		s, err := nodepki.NewTrustSet(active.issuer, pems)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	ids := func(c startupCA) nodepki.CAIdentity {
		a, _, err := trust(c).Identities()
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	from, to := ids(c1), ids(c2)
	if _, err := db.ExecContext(ctx, `UPDATE node_ca_rotation SET phase='staged',generation=1,from_ca_sha256=$1,from_spki_sha256=$2,to_ca_sha256=$3,to_spki_sha256=$4,staged_at=clock_timestamp(),staged_by='admin' WHERE id=1`, from.CertSHA256[:], from.SPKISHA256[:], to.CertSHA256[:], to.SPKISHA256[:]); err != nil {
		t.Fatal(err)
	}
	if _, phase, err := nodeCARotationStartup(ctx, db, trust(c1, c2)); err != nil || phase != enrollment.NodeCAPhaseStaged {
		t.Fatalf("staged source refused %q %v", phase, err)
	}
	for name, c := range map[string]struct {
		trust *nodepki.TrustSet
		want  error
	}{
		"swapped":           {trust(c2, c1), enrollment.ErrNodeCACutoverNotRecorded},
		"swapped re-signed": {trust(c2.resigned(t), c1), enrollment.ErrNodeCACutoverNotRecorded},
		"third CA":          {trust(c3, c1), enrollment.ErrNodeCANotInRotation},
	} {
		if _, _, err := nodeCARotationStartup(ctx, db, c.trust); !errors.Is(err, c.want) {
			t.Errorf("staged %s: %v, want %v", name, err, c.want)
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE node_ca_rotation SET phase='cut_over',generation=2,cut_over_at=clock_timestamp(),cut_over_by='admin',cut_over_excluded='{}' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	for _, ok := range []*nodepki.TrustSet{trust(c2, c1), trust(c2), trust(c1, c2)} {
		if _, phase, err := nodeCARotationStartup(ctx, db, ok); err != nil || phase != enrollment.NodeCAPhaseCutOver {
			t.Fatalf("cut_over refused %q %v", phase, err)
		}
	}
	if _, _, err := nodeCARotationStartup(ctx, db, trust(c3, c2)); !errors.Is(err, enrollment.ErrNodeCANotInRotation) {
		t.Fatalf("cut_over third CA: %v", err)
	}
}
