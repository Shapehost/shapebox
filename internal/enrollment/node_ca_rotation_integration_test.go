//go:build integration

package enrollment

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// OPS-05 K2b (docs/design/authority-key-rotation.md §2.2, §2.3, §2.7): the
// durable node CA rotation state and its commands.

type rotationCA struct {
	issuer *nodepki.Issuer
	pem    []byte
	key    []byte
	id     nodepki.CAIdentity
}

func newRotationCA(t *testing.T) rotationCA {
	t.Helper()
	ca, key, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.NewIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return rotationCA{issuer: issuer, pem: ca, key: key, id: caIdentity(t, ca)}
}

func caIdentity(t *testing.T, caPEM []byte) nodepki.CAIdentity {
	t.Helper()
	cert, err := nodepki.ParseCA(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	id, err := nodepki.IdentityOf(cert)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// resignCA issues another self-signed certificate for the key of ca: a
// different certificate hash, the same SPKI identity.
func resignCA(t *testing.T, ca rotationCA) []byte {
	t.Helper()
	block, _ := pem.Decode(ca.pem)
	old, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(ca.key)
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer := key.(crypto.Signer)
	tmpl := &x509.Certificate{SerialNumber: new(big.Int).Add(old.SerialNumber, big.NewInt(1)), Subject: old.Subject, NotBefore: old.NotBefore, NotAfter: old.NotAfter.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: old.KeyUsage}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// restart is a control plane started with active and the verify-only CAs:
// a new store on the same database, like cmd/control-plane builds it.
func restart(t *testing.T, db *sql.DB, active rotationCA, verify ...[]byte) *Store {
	t.Helper()
	trust, err := nodepki.NewTrustSet(active.issuer, verify)
	if err != nil {
		t.Fatal(err)
	}
	a, v, err := trust.Identities()
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(db, trust.Issuer())
	s.SetNodeCATrust(NodeCATrust{Active: a, VerifyOnly: v})
	return s
}

func wantRefusal(t *testing.T, err, want error) {
	t.Helper()
	var typed *NodeCARotationError
	if !errors.Is(err, want) || (errors.As(want, &typed) && !errors.As(err, &typed)) {
		t.Fatalf("error %v, want %v", err, want)
	}
}

func enrollNode(t *testing.T, s *Store, ctx context.Context, key string) Identity {
	t.Helper()
	ticket, err := s.Issue(ctx, "admin", "pool", key, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.Redeem(ctx, ticket.Token, csr(t))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// drain ends a node's usable certificates under issuer, as an hour of leaf
// expiry would (status retired is what a fenced restore writes).
func drain(t *testing.T, db *sql.DB, ctx context.Context, node string, issuer [32]byte) {
	t.Helper()
	if _, err := db.ExecContext(ctx, `UPDATE node_certificates SET status='retired',overlap_until=NULL WHERE node_id=$1 AND issuer_sha256=$2`, node, issuer[:]); err != nil {
		t.Fatal(err)
	}
}

func TestNodeCARotationStageAbandonAndDurability(t *testing.T) {
	_, db, ctx := fixture(t)
	c1, c2 := newRotationCA(t), newRotationCA(t)
	s := restart(t, db, c1, c2.pem)
	var phases []string
	s.OnNodeCARotationPhase(func(p string) { phases = append(phases, p) })

	st, err := s.NodeCARotationStatus(ctx, "admin")
	if err != nil || st.Phase != NodeCAPhaseSteady || st.Generation != 0 || st.From != nil || st.To != nil || st.Readiness != nil {
		t.Fatalf("initial status %+v %v", st, err)
	}
	if st.Active == nil || st.Active.SPKISHA256 != hexID(c1.id.SPKISHA256) || len(st.VerifyOnly) != 1 || st.VerifyOnly[0].CertSHA256 != hexID(c2.id.CertSHA256) {
		t.Fatalf("loaded trust not reported: %+v", st)
	}
	node := enrollNode(t, s, ctx, "rotation-node")

	// Typed refusals, none of which moves the state.
	if _, err = s.StageNodeCA(ctx, "viewer", hexID(c2.id.CertSHA256)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("viewer stage: %v", err)
	}
	if _, err = s.NodeCARotationStatus(ctx, "viewer"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("viewer status: %v", err)
	}
	if _, err = s.StageNodeCA(ctx, "admin", hexID(c1.id.CertSHA256)); err == nil {
		t.Fatal("staged the active CA")
	} else {
		wantRefusal(t, err, ErrNodeCAVerifyNotLoaded)
	}
	if _, err = s.StageNodeCA(ctx, "admin", "AB"+hexID(c2.id.CertSHA256)[2:]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("uppercase hash: %v", err)
	}
	if _, err = s.CutOverNodeCA(ctx, "viewer", hexID(c1.id.CertSHA256), hexID(c2.id.CertSHA256), nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("viewer cutover: %v", err)
	}
	// Nothing is staged: cut-over has no rotation to finish.
	_, err = s.CutOverNodeCA(ctx, "admin", hexID(c1.id.CertSHA256), hexID(c2.id.CertSHA256), nil)
	wantRefusal(t, err, ErrNodeCAPhase)

	st, err = s.StageNodeCA(ctx, "admin", hexID(c2.id.CertSHA256))
	if err != nil {
		t.Fatal(err)
	}
	if st.Phase != NodeCAPhaseStaged || st.Generation != 1 || st.StagedBy != "admin" || st.StagedAt == nil || st.From == nil || st.To == nil ||
		st.From.CertSHA256 != hexID(c1.id.CertSHA256) || st.From.SPKISHA256 != hexID(c1.id.SPKISHA256) ||
		st.To.CertSHA256 != hexID(c2.id.CertSHA256) || st.To.SPKISHA256 != hexID(c2.id.SPKISHA256) {
		t.Fatalf("staged status %+v", st)
	}
	// Repeating the same stage returns the state; it does not move it.
	if again, err := s.StageNodeCA(ctx, "admin", hexID(c2.id.CertSHA256)); err != nil || again.Generation != 1 || again.Phase != NodeCAPhaseStaged {
		t.Fatalf("stage replay %+v %v", again, err)
	}
	// The enrolled node never reported the successor (K3 report), so the
	// cut-over is refused (Q7).
	_, err = s.CutOverNodeCA(ctx, "admin", hexID(c1.id.CertSHA256), hexID(c2.id.CertSHA256), nil)
	wantRefusal(t, err, ErrNodeCANodesNotReady)

	// REV_S3 nodes see nothing of the rotation: ca_pem stays the one active
	// CA they pin, and the leaf is under it.
	rotated, err := s.Rotate(ctx, leaf(t, node), "staged-rotate", csr(t))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rotated.CAPEM, c1.pem) || !revs3Accepts(c1.pem, rotated) || !bytes.Equal(issuerOf(t, db, ctx, rotated), c1.id.CertSHA256[:]) {
		t.Fatal("staged rotation changed what a REV_S3 node receives")
	}
	if err = s.AcknowledgeRotation(ctx, leaf(t, rotated), "staged-rotate"); err != nil {
		t.Fatal(err)
	}

	// Durable: a restarted control plane reads the same state.
	s = restart(t, db, c1, c2.pem)
	st, err = s.NodeCARotationStatus(ctx, "admin")
	if err != nil || st.Phase != NodeCAPhaseStaged || st.Generation != 1 || st.To.CertSHA256 != hexID(c2.id.CertSHA256) || st.StagedBy != "admin" {
		t.Fatalf("status after restart %+v %v", st, err)
	}

	// Retire refuses a loaded CA, by certificate and by key, and a CA the
	// phase does not name.
	_, err = s.RetireNodeCA(ctx, "admin", c1.pem)
	wantRefusal(t, err, ErrNodeCAStillLoaded)
	_, err = s.RetireNodeCA(ctx, "admin", c2.pem)
	wantRefusal(t, err, ErrNodeCAStillLoaded)
	_, err = s.RetireNodeCA(ctx, "admin", resignCA(t, c2))
	wantRefusal(t, err, ErrNodeCAStillLoaded)
	s = restart(t, db, c1)
	_, err = s.RetireNodeCA(ctx, "admin", newRotationCA(t).pem)
	wantRefusal(t, err, ErrNodeCAPhase)
	if _, err = s.RetireNodeCA(ctx, "admin", []byte("not a certificate")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("garbage PEM: %v", err)
	}
	if _, err = s.RetireNodeCA(ctx, "viewer", c2.pem); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("viewer retire: %v", err)
	}

	// Retiring the staged successor abandons the rotation.
	st, err = s.RetireNodeCA(ctx, "admin", c2.pem)
	if err != nil {
		t.Fatal(err)
	}
	if st.Phase != NodeCAPhaseSteady || st.Generation != 2 || st.From != nil || st.To != nil || len(st.Retired) != 1 ||
		st.Retired[0].SPKISHA256 != hexID(c2.id.SPKISHA256) || st.Retired[0].CertSHA256 != hexID(c2.id.CertSHA256) || st.Retired[0].RetiredBy != "admin" || st.Retired[0].Generation != 2 {
		t.Fatalf("abandon status %+v", st)
	}
	// Repeating it, or retiring the same key under another certificate,
	// returns the state.
	for _, p := range [][]byte{c2.pem, resignCA(t, c2)} {
		if again, err := s.RetireNodeCA(ctx, "admin", p); err != nil || again.Generation != 2 || len(again.Retired) != 1 {
			t.Fatalf("retire replay %+v %v", again, err)
		}
	}

	// The retired key is found in either slot, by SPKI.
	other := newRotationCA(t)
	retired, err := RetiredNodeCAKeys(ctx, db, []nodepki.CAIdentity{c1.id, c2.id, caIdentity(t, resignCA(t, c2)), other.id})
	if err != nil || len(retired) != 2 || retired[0] != c2.id || retired[1].SPKISHA256 != c2.id.SPKISHA256 || retired[1].CertSHA256 == c2.id.CertSHA256 {
		t.Fatalf("retired keys %v %v", retired, err)
	}
	// A retired key cannot be staged again, even re-signed.
	resigned := resignCA(t, c2)
	s = restart(t, db, c1, resigned)
	_, err = s.StageNodeCA(ctx, "admin", hexID(caIdentity(t, resigned).CertSHA256))
	wantRefusal(t, err, ErrNodeCARetired)

	if phase, err := NodeCARotationPhase(ctx, db); err != nil || phase != NodeCAPhaseSteady {
		t.Fatalf("phase %q %v", phase, err)
	}
	// The first store saw: status, stage, stage replay (refusals report nothing).
	if len(phases) != 3 || phases[0] != NodeCAPhaseSteady || phases[1] != NodeCAPhaseStaged || phases[2] != NodeCAPhaseStaged {
		t.Fatalf("phase callback %v", phases)
	}
}

// The interim replacement (docs/runbooks/node-ca-replacement.md): C2 active,
// C1 verify-only, then C1 dropped and retired from steady once drained.
func TestNodeCARetireRequiresDrain(t *testing.T) {
	_, db, ctx := fixture(t)
	c1, c2 := newRotationCA(t), newRotationCA(t)
	s1 := restart(t, db, c1)
	node := enrollNode(t, s1, ctx, "drain-node")
	second := enrollNode(t, s1, ctx, "drain-second")

	s2 := restart(t, db, c2, c1.pem)
	_, err := s2.RetireNodeCA(ctx, "admin", c1.pem)
	wantRefusal(t, err, ErrNodeCAStillLoaded)
	// The verify-only C1 cannot be staged: it signed usable certificates,
	// so it is a predecessor, not a successor.
	_, err = s2.StageNodeCA(ctx, "admin", hexID(c1.id.CertSHA256))
	wantRefusal(t, err, ErrNodeCAVerifyHasCertificates)

	rotated, err := s2.Rotate(ctx, leaf(t, node), "drain-rotate", csr(t))
	if err != nil {
		t.Fatal(err)
	}
	// Not acknowledged: node's C1 certificate stays usable in its overlap.
	_ = rotated
	st, err := s2.NodeCARotationStatus(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]NodeCAIssuerCount{}
	for _, c := range st.ByIssuer {
		counts[c.Issuer] = c
	}
	// node: C2 active + C1 overlap; second: C1 active.
	if len(st.ByIssuer) != 2 || st.ByIssuerTruncated || counts[hexID(c1.id.CertSHA256)].Certificates != 2 || counts[hexID(c1.id.CertSHA256)].Nodes != 2 ||
		counts[hexID(c1.id.CertSHA256)].Loaded != "verify_only" || counts[hexID(c2.id.CertSHA256)].Certificates != 1 || counts[hexID(c2.id.CertSHA256)].Loaded != "active" {
		t.Fatalf("by issuer %+v", st.ByIssuer)
	}

	s3 := restart(t, db, c2)
	_, err = s3.RetireNodeCA(ctx, "admin", c1.pem)
	wantRefusal(t, err, ErrNodeCANotDrained)
	if st, err = s3.NodeCARotationStatus(ctx, "admin"); err != nil || st.ByIssuer[0].Loaded != "none" && st.ByIssuer[1].Loaded != "none" {
		t.Fatalf("unloaded issuer role %+v %v", st.ByIssuer, err)
	}

	// A revoked node's certificates do not hold the drain.
	if err = s3.Revoke(ctx, "admin", second.NodeID); err != nil {
		t.Fatal(err)
	}
	_, err = s3.RetireNodeCA(ctx, "admin", c1.pem)
	wantRefusal(t, err, ErrNodeCANotDrained) // node's C1 overlap row
	// Only node's rows end: the revoked second node keeps its usable C1
	// certificate, which must not count.
	drain(t, db, ctx, node.NodeID, c1.id.CertSHA256)

	// A usable certificate with no issuer (before 0076) blocks too.
	if _, err = db.ExecContext(ctx, `INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES('legacy','pool','9',decode(repeat('09',32),'hex'),clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status) VALUES(decode(repeat('09',32),'hex'),'legacy','9','legacy',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','active')`); err != nil {
		t.Fatal(err)
	}
	st, err = s3.NodeCARotationStatus(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	var unknown int64
	for _, c := range st.ByIssuer {
		if c.Issuer == "" && c.Loaded == "unknown" {
			unknown = c.Certificates
		}
	}
	if unknown != 1 {
		t.Fatalf("unattributed count %+v", st.ByIssuer)
	}
	_, err = s3.RetireNodeCA(ctx, "admin", c1.pem)
	wantRefusal(t, err, ErrNodeCAUnattributed)
	s4 := restart(t, db, c2, newRotationCA(t).pem)
	_, err = s4.StageNodeCA(ctx, "admin", hexID(s4.trust.VerifyOnly[0].CertSHA256))
	wantRefusal(t, err, ErrNodeCAUnattributed)
	// An expired legacy row does not.
	if _, err = db.ExecContext(ctx, `UPDATE node_certificates SET status='retired' WHERE node_id='legacy'`); err != nil {
		t.Fatal(err)
	}

	st, err = s3.RetireNodeCA(ctx, "admin", c1.pem)
	if err != nil || st.Phase != NodeCAPhaseSteady || st.Generation != 1 || len(st.Retired) != 1 || st.Retired[0].SPKISHA256 != hexID(c1.id.SPKISHA256) {
		t.Fatalf("retire %+v %v", st, err)
	}
	// Retired history cannot be rewritten or removed, and the rotation row
	// cannot be deleted.
	for _, q := range []string{`UPDATE node_ca_retired SET retired_by='x'`, `DELETE FROM node_ca_retired`, `DELETE FROM node_ca_rotation`} {
		if _, err = db.ExecContext(ctx, q); err == nil {
			t.Fatalf("%s accepted", q)
		}
	}
	retired, err := RetiredNodeCAKeys(ctx, db, []nodepki.CAIdentity{c2.id, c1.id})
	if err != nil || len(retired) != 1 || retired[0] != c1.id {
		t.Fatalf("retired %v %v", retired, err)
	}
}

// A store without the loaded trust set refuses every rotation command after
// the administrator check.
func TestNodeCARotationNeedsTrust(t *testing.T) {
	s, _, ctx := fixture(t)
	_, err := s.StageNodeCA(ctx, "admin", hexID([32]byte{1}))
	wantRefusal(t, err, ErrNodeCATrustUnknown)
	_, err = s.RetireNodeCA(ctx, "admin", newRotationCA(t).pem)
	wantRefusal(t, err, ErrNodeCATrustUnknown)
	if _, err = s.StageNodeCA(ctx, "viewer", hexID([32]byte{1})); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("viewer before trust: %v", err)
	}
	if st, err := s.NodeCARotationStatus(ctx, "admin"); err != nil || st.Active != nil || st.Phase != NodeCAPhaseSteady {
		t.Fatalf("status %+v %v", st, err)
	}
}

// SEC-07: stage and retire each append one audit event in their own
// transaction, with public identities only; replays and refusals (a refused
// cut-over too) append nothing (design §6.1).
func TestNodeCARotationAudit(t *testing.T) {
	_, db, ctx := fixture(t)
	c1, c2 := newRotationCA(t), newRotationCA(t)
	s := restart(t, db, c1, c2.pem)
	if _, err := s.StageNodeCA(ctx, "admin", hexID(c2.id.CertSHA256)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StageNodeCA(ctx, "admin", hexID(c2.id.CertSHA256)); err != nil {
		t.Fatal(err)
	}
	_, err := s.CutOverNodeCA(ctx, "admin", hexID(c1.id.CertSHA256), hexID(c2.id.CertSHA256), []string{"0123456789abcdef0123456789abcdef"})
	wantRefusal(t, err, ErrNodeCAExclusionUnknown)
	_, err = s.RetireNodeCA(ctx, "admin", c2.pem)
	wantRefusal(t, err, ErrNodeCAStillLoaded)
	s = restart(t, db, c1)
	for i := 0; i < 2; i++ {
		if _, err = s.RetireNodeCA(ctx, "admin", c2.pem); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := db.QueryContext(ctx, `SELECT action,actor_kind,actor_id,platform_admin,target_kind,target_id,details::text FROM audit_events ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type event struct {
		action, kind, actor, targetKind, target string
		admin                                   bool
		details                                 map[string]any
	}
	var got []event
	for rows.Next() {
		var e event
		var details string
		if err = rows.Scan(&e.action, &e.kind, &e.actor, &e.admin, &e.targetKind, &e.target, &details); err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal([]byte(details), &e.details); err != nil {
			t.Fatal(err)
		}
		got = append(got, e)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("events %+v", got)
	}
	stage, retire := got[0], got[1]
	if stage.action != "authority.node_ca.stage" || stage.kind != "user" || stage.actor != "admin" || !stage.admin || stage.targetKind != "node_ca" || stage.target != hexID(c2.id.CertSHA256) ||
		stage.details["generation"] != float64(1) || stage.details["from_ca_sha256"] != hexID(c1.id.CertSHA256) || stage.details["from_spki_sha256"] != hexID(c1.id.SPKISHA256) ||
		stage.details["to_ca_sha256"] != hexID(c2.id.CertSHA256) || stage.details["to_spki_sha256"] != hexID(c2.id.SPKISHA256) || len(stage.details) != 5 {
		t.Fatalf("stage event %+v", stage)
	}
	if retire.action != "authority.node_ca.retire" || retire.actor != "admin" || retire.target != hexID(c2.id.CertSHA256) || retire.details["generation"] != float64(2) ||
		retire.details["previous_phase"] != "staged" || retire.details["ca_sha256"] != hexID(c2.id.CertSHA256) || retire.details["spki_sha256"] != hexID(c2.id.SPKISHA256) || len(retire.details) != 4 {
		t.Fatalf("retire event %+v", retire)
	}
	receipt, err := audit.VerifyDatabase(ctx, db, 1, true)
	if err != nil || receipt.Result != audit.ResultPassUnanchoredTail {
		t.Fatalf("audit chain: %+v %v", receipt, err)
	}
}

// A predecessor whose certificates are all drained (expired, retired) is
// still a predecessor: stage refuses any CA that ever signed a node
// certificate, not only one with a usable certificate.
func TestNodeCAStageRefusesDrainedPredecessor(t *testing.T) {
	_, db, ctx := fixture(t)
	c1, c2 := newRotationCA(t), newRotationCA(t)
	s1 := restart(t, db, c1)
	node := enrollNode(t, s1, ctx, "drained-predecessor")
	drain(t, db, ctx, node.NodeID, c1.id.CertSHA256)
	s2 := restart(t, db, c2, c1.pem)
	if st, err := s2.NodeCARotationStatus(ctx, "admin"); err != nil || len(st.ByIssuer) != 0 {
		t.Fatalf("drained status %+v %v", st, err)
	}
	_, err := s2.StageNodeCA(ctx, "admin", hexID(c1.id.CertSHA256))
	wantRefusal(t, err, ErrNodeCAVerifyHasCertificates)
	if phase, err := NodeCARotationPhase(ctx, db); err != nil || phase != NodeCAPhaseSteady {
		t.Fatalf("phase %q %v", phase, err)
	}
}

// Concurrent commands serialize on the rotation row: of two stages naming
// different successors one wins and the other gets a typed conflict; two
// identical stages move the generation once and write one audit event.
func TestNodeCARotationConcurrentStage(t *testing.T) {
	_, db, ctx := fixture(t)
	c1, c2, c3 := newRotationCA(t), newRotationCA(t), newRotationCA(t)
	sa, sb := restart(t, db, c1, c2.pem), restart(t, db, c1, c3.pem)
	errs := make(chan error, 2)
	for _, c := range []struct {
		s  *Store
		to rotationCA
	}{{sa, c2}, {sb, c3}} {
		go func(s *Store, to rotationCA) {
			_, err := s.StageNodeCA(ctx, "admin", hexID(to.id.CertSHA256))
			errs <- err
		}(c.s, c.to)
	}
	var won, conflict int
	for i := 0; i < 2; i++ {
		switch err := <-errs; {
		case err == nil:
			won++
		case errors.Is(err, ErrNodeCAPhase):
			conflict++
		default:
			t.Fatalf("concurrent stage: %v", err)
		}
	}
	if won != 1 || conflict != 1 {
		t.Fatalf("won %d conflict %d", won, conflict)
	}

	_, db2, ctx2 := fixture(t)
	d1, d2 := newRotationCA(t), newRotationCA(t)
	s1, s2 := restart(t, db2, d1, d2.pem), restart(t, db2, d1, d2.pem)
	for _, s := range []*Store{s1, s2} {
		go func(s *Store) {
			_, err := s.StageNodeCA(ctx2, "admin", hexID(d2.id.CertSHA256))
			errs <- err
		}(s)
	}
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("identical concurrent stage: %v", err)
		}
	}
	var generation, events int64
	if err := db2.QueryRowContext(ctx2, `SELECT generation FROM node_ca_rotation WHERE id=1`).Scan(&generation); err != nil || generation != 1 {
		t.Fatalf("generation %d %v", generation, err)
	}
	if err := db2.QueryRowContext(ctx2, `SELECT count(*) FROM audit_events WHERE action='authority.node_ca.stage'`).Scan(&events); err != nil || events != 1 {
		t.Fatalf("stage events %d %v", events, err)
	}
}

// An expired certificate does not hold the drain, even while its row still
// says active (nothing moves a row at expiry).
func TestNodeCARetireIgnoresExpiredCertificate(t *testing.T) {
	_, db, ctx := fixture(t)
	c1, c2 := newRotationCA(t), newRotationCA(t)
	s1 := restart(t, db, c1)
	node := enrollNode(t, s1, ctx, "expired-node")
	if _, err := db.ExecContext(ctx, `UPDATE node_certificates SET not_before=clock_timestamp()-interval '2 hours',not_after=clock_timestamp()-interval '1 second' WHERE node_id=$1 AND status='active'`, node.NodeID); err != nil {
		t.Fatal(err)
	}
	s2 := restart(t, db, c2)
	st, err := s2.RetireNodeCA(ctx, "admin", c1.pem)
	if err != nil || st.Phase != NodeCAPhaseSteady || len(st.Retired) != 1 || len(st.ByIssuer) != 0 {
		t.Fatalf("retire after expiry %+v %v", st, err)
	}
}
