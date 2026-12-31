// Package enrollment implements one-use enrollment and authenticated inventory.
// A successful heartbeat never makes a node schedulable.
package enrollment

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hoststack"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradeevents"
)

var ErrUnauthorized = errors.New("enrollment unauthorized")
var ErrConflict = errors.New("enrollment request conflict")
var ErrInvalid = errors.New("invalid enrollment request")
var ErrUnavailable = errors.New("enrollment unavailable")
var ErrStaleSequence = errors.New("stale heartbeat sequence")

type Issuer interface {
	Issue(*x509.CertificateRequest, string, string) ([]byte, []byte, error)
}
type Store struct {
	db     *sql.DB
	issuer Issuer
	// active is the SHA-256 of the DER of the issuer's CA certificate, when
	// the issuer exposes it (nodepki.Issuer does). Every certificate the
	// store records must then be signed by that CA (issuedBy).
	active []byte
	// Node CA rotation commands use the loaded trust set and phase metric callback.
	trust   *NodeCATrust
	onPhase func(phase string)
	// Startup-only advisory for the administrator rotation view.
	authorityRotationDue bool
}

// activeCA is implemented by nodepki.Issuer.
type activeCA interface{ Certificate() *x509.Certificate }

func NewStore(db *sql.DB, issuer Issuer) *Store {
	s := &Store{db: db, issuer: issuer}
	if a, ok := issuer.(activeCA); ok {
		if ca := a.Certificate(); ca != nil {
			sum := sha256.Sum256(ca.Raw)
			s.active = sum[:]
		}
	}
	return s
}

// issuedBy returns the issuer_sha256 of a certificate the issuer just
// returned (OPS-05 K2, migration 0076): the SHA-256 of the DER of the one CA
// certificate in caPEM, which must have signed the leaf. When the store knows
// the active CA, a leaf signed by any other CA is refused, so a verify-only CA
// (nodepki.TrustSet) can never authorize a new node certificate. caPEM is
// what the node receives as ca_pem; it stays exactly one certificate, the
// form a REV_S3 node compares with its pin.
func (s *Store) issuedBy(leaf *x509.Certificate, caPEM []byte) ([]byte, error) {
	block, rest := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalid
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.CheckSignatureFrom(ca) != nil {
		return nil, ErrInvalid
	}
	sum := sha256.Sum256(ca.Raw)
	if s.active != nil && !bytes.Equal(sum[:], s.active) {
		return nil, ErrInvalid
	}
	return sum[:], nil
}

type Ticket struct {
	ReservedNodeID string    `json:"reserved_node_id,omitempty"`
	ID             string    `json:"id"`
	Pool           string    `json:"pool"`
	ExpiresAt      time.Time `json:"expires_at"`
	Token          string    `json:"-"`
}
type Identity struct {
	NodeID         string    `json:"node_id"`
	Pool           string    `json:"pool"`
	CertificatePEM []byte    `json:"certificate_pem"`
	CAPEM          []byte    `json:"ca_pem"`
	ExpiresAt      time.Time `json:"expires_at"`
}
type Node struct {
	ArtifactPolicyApproved bool            `json:"artifact_policy_approved"`
	ReadinessScope         string          `json:"readiness_scope,omitempty"`
	LinuxSmokeCurrent      bool            `json:"linux_smoke_current"`
	ID                     string          `json:"id"`
	Pool                   string          `json:"pool"`
	State                  string          `json:"state"`
	Sequence               int64           `json:"sequence"`
	Capabilities           json.RawMessage `json:"capabilities"`
	LastHeartbeat          *time.Time      `json:"last_heartbeat"`
	ExpiresAt              time.Time       `json:"certificate_expires_at"`
}

func text(s string, max int) bool { return len(s) > 0 && len(s) <= max && !strings.ContainsRune(s, 0) }
func randomID() (string, error) {
	var b [16]byte
	_, err := rand.Read(b[:])
	return hex.EncodeToString(b[:]), err
}
func tokenHash(raw string) ([]byte, error) {
	b, e := base64.RawURLEncoding.DecodeString(raw)
	if e != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != raw {
		return nil, ErrUnauthorized
	}
	sum := sha256.Sum256(append([]byte("agents-cloud/enrollment/v1\x00"), b...))
	return sum[:], nil
}
func admin(ctx context.Context, tx *sql.Tx, id string) error {
	var found string
	err := tx.QueryRowContext(ctx, "SELECT id FROM auth_users WHERE id=$1 AND platform_admin AND disabled_at IS NULL FOR SHARE", id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnauthorized
	}
	return err
}
func (s *Store) Issue(ctx context.Context, actor, pool, key string, ttl time.Duration) (Ticket, error) {
	if !text(actor, 128) || !text(pool, 128) || !text(key, 256) || ttl < time.Minute || ttl > time.Hour || ttl%time.Second != 0 {
		return Ticket{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Ticket{}, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return Ticket{}, err
	}
	// Scope-level serialization prevents generating two secrets for one receipt.
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", actor+"\x1f"+key); err != nil {
		return Ticket{}, err
	}
	var t Ticket
	var seconds int64
	err = tx.QueryRowContext(ctx, "SELECT id,pool,expires_at,requested_ttl_seconds,COALESCE(reserved_node_id,'') FROM enrollment_tickets WHERE issuer_user_id=$1 AND idempotency_key=$2", actor, key).Scan(&t.ID, &t.Pool, &t.ExpiresAt, &seconds, &t.ReservedNodeID)
	if err == nil {
		if t.Pool != pool || seconds != int64(ttl/time.Second) {
			return Ticket{}, ErrConflict
		}
		return t, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Ticket{}, err
	}
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return Ticket{}, err
	}
	t.Token = base64.RawURLEncoding.EncodeToString(raw)
	hash, _ := tokenHash(t.Token)
	t.ID, err = randomID()
	if err != nil {
		return Ticket{}, err
	}
	t.ReservedNodeID, err = randomID()
	if err != nil {
		return Ticket{}, err
	}
	t.Pool = pool
	err = tx.QueryRowContext(ctx, `INSERT INTO enrollment_tickets(id,pool,issuer_user_id,idempotency_key,requested_ttl_seconds,token_hash,expires_at,reserved_node_id) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp()+($5::bigint*interval '1 second'),$7) RETURNING expires_at`, t.ID, pool, actor, key, int64(ttl/time.Second), hash, t.ReservedNodeID).Scan(&t.ExpiresAt)
	if err != nil {
		return Ticket{}, err
	}
	// The ticket ID and reserved node ID only: never the token or its hash,
	// and not the pool name, which is free text.
	if err = audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "enrollment.ticket.issue", audit.OutcomeSucceeded).Target("", t.ID).With("reserved_node_id", t.ReservedNodeID, "ttl_seconds", int64(ttl/time.Second))); err != nil {
		return Ticket{}, err
	}
	return t, nil
}

// parseCSR parses and verifies the certificate request of a redeem. Both
// redeem routes call it before the token is looked up, so its input comes
// from any client that reaches the route (SEC-14, FuzzParseCSR).
func parseCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	if len(csrPEM) > 16384 {
		return nil, ErrInvalid
	}
	block, rest := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalid
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, ErrInvalid
	}
	return csr, nil
}
func (s *Store) Redeem(ctx context.Context, raw string, csrPEM []byte) (Identity, error) {
	hash, err := tokenHash(raw)
	if err != nil {
		return Identity{}, err
	}
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return Identity{}, err
	}
	csrHash := sha256.Sum256(csr.Raw)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Identity{}, err
	}
	defer tx.Rollback()
	var id string
	err = tx.QueryRowContext(ctx, "SELECT id FROM enrollment_tickets WHERE token_hash=$1 FOR UPDATE", hash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return Identity{}, ErrUnavailable
	}
	if err != nil {
		return Identity{}, err
	}
	var pool string
	var consumed, expired, cancelled bool
	var nodeID, reservedNodeID sql.NullString
	var previous, certPEM, caPEM []byte
	err = tx.QueryRowContext(ctx, `SELECT pool,consumed_at IS NOT NULL,expires_at<=clock_timestamp(),cancelled_at IS NOT NULL,node_id,csr_sha256,certificate_pem,ca_pem,reserved_node_id FROM enrollment_tickets WHERE id=$1`, id).Scan(&pool, &consumed, &expired, &cancelled, &nodeID, &previous, &certPEM, &caPEM, &reservedNodeID)
	if err != nil {
		return Identity{}, err
	}
	// A cancelled ticket is indistinguishable from an expired one to the redeemer.
	if cancelled {
		return Identity{}, ErrUnavailable
	}
	if consumed {
		if !bytes.Equal(previous, csrHash[:]) {
			return Identity{}, ErrConflict
		}
		var expiry time.Time
		var lockedNode string
		err = tx.QueryRowContext(ctx, "SELECT id FROM nodes WHERE id=$1 FOR SHARE", nodeID.String).Scan(&lockedNode)
		if errors.Is(err, sql.ErrNoRows) {
			return Identity{}, ErrUnavailable
		}
		if err != nil {
			return Identity{}, err
		}
		err = tx.QueryRowContext(ctx, `SELECT c.not_after FROM nodes n JOIN node_certificates c ON c.node_id=n.id JOIN enrollment_tickets t ON t.node_id=n.id WHERE t.id=$2 AND n.id=$1 AND n.state='Validating' AND n.revoked_at IS NULL AND c.certificate_pem=t.certificate_pem AND c.not_before<=clock_timestamp() AND c.not_after>clock_timestamp() AND (c.status='active' OR (c.status='overlap' AND c.overlap_until>clock_timestamp()))`, nodeID.String, id).Scan(&expiry)
		if errors.Is(err, sql.ErrNoRows) {
			return Identity{}, ErrUnavailable
		}
		if err != nil {
			return Identity{}, err
		}
		return Identity{nodeID.String, pool, certPEM, caPEM, expiry}, tx.Commit()
	}
	if expired || s.issuer == nil {
		return Identity{}, ErrUnavailable
	}
	newID := reservedNodeID.String
	if !reservedNodeID.Valid {
		newID, err = randomID()
		if err != nil {
			return Identity{}, err
		}
	}
	certPEM, caPEM, err = s.issuer.Issue(csr, newID, pool)
	if err != nil {
		return Identity{}, ErrInvalid
	}
	certBlock, rest := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return Identity{}, ErrInvalid
	}
	leaf, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return Identity{}, ErrInvalid
	}
	requestedKey, _ := x509.MarshalPKIXPublicKey(csr.PublicKey)
	issuedKey, _ := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if !bytes.Equal(requestedKey, issuedKey) || leaf.IsCA || leaf.NotAfter.Sub(leaf.NotBefore) > 24*time.Hour || leaf.NotAfter.Before(time.Now()) || leaf.SerialNumber == nil {
		return Identity{}, ErrInvalid
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return Identity{}, ErrInvalid
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return Identity{}, ErrInvalid
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+newID {
		return Identity{}, ErrInvalid
	}
	issuer, err := s.issuedBy(leaf, caPEM)
	if err != nil {
		return Identity{}, err
	}
	fingerprint := sha256.Sum256(leaf.Raw)
	_, err = tx.ExecContext(ctx, `INSERT INTO nodes(id,pool,state,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES($1,$2,'Validating',$3,$4,$5,$6)`, newID, pool, leaf.SerialNumber.String(), fingerprint[:], leaf.NotBefore, leaf.NotAfter)
	if err != nil {
		return Identity{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status,issuer_sha256) VALUES($1,$2,$3,$4,$5,$6,'active',$7)`, fingerprint[:], newID, leaf.SerialNumber.String(), certPEM, leaf.NotBefore, leaf.NotAfter, issuer)
	if err != nil {
		return Identity{}, err
	}
	var consumedID string
	err = tx.QueryRowContext(ctx, `UPDATE enrollment_tickets SET consumed_at=clock_timestamp(),node_id=$2,csr_sha256=$3,certificate_pem=$4,ca_pem=$5,certificate_der=$6 WHERE id=$1 AND expires_at>clock_timestamp() AND consumed_at IS NULL AND cancelled_at IS NULL RETURNING id`, id, newID, csrHash[:], certPEM, caPEM, leaf.Raw).Scan(&consumedID)
	if errors.Is(err, sql.ErrNoRows) {
		return Identity{}, ErrUnavailable
	}
	if err != nil {
		return Identity{}, err
	}
	// The new node is the actor, identified by the certificate just issued
	// to it; it authenticated with the one-shot ticket.
	if err = audit.RecordAndCommit(ctx, tx, audit.Node(newID, fingerprint[:], "enrollment.redeem", audit.OutcomeSucceeded).Authn(audit.AuthnTicket, "").Target("", newID).With("ticket_id", id, "csr_sha256", hex.EncodeToString(csrHash[:]))); err != nil {
		return Identity{}, err
	}
	return Identity{newID, pool, certPEM, caPEM, leaf.NotAfter}, nil
}
func (s *Store) Heartbeat(ctx context.Context, leaf *x509.Certificate, seq int64, capabilities json.RawMessage) (Node, error) {
	return s.heartbeat(ctx, leaf, seq, capabilities, nil)
}

func (s *Store) heartbeat(ctx context.Context, leaf *x509.Certificate, seq int64, capabilities json.RawMessage, want *upgradeHeartbeatExpectation) (Node, error) {
	if leaf == nil || len(leaf.Raw) == 0 || seq <= 0 || len(capabilities) > 16384 {
		return Node{}, ErrInvalid
	}
	object, ok := heartbeatCapabilities(capabilities)
	if !ok {
		return Node{}, ErrInvalid
	}
	var generation *string
	if raw, ok := object["host_generation_sha256"]; ok {
		var g string
		if json.Unmarshal(raw, &g) != nil || !generationPattern.MatchString(g) {
			return Node{}, ErrInvalid
		}
		generation = &g
	}
	// CKP-22: the optional host-stack guard report must be well formed, so the
	// resume gate and the maintenance plan read only typed states.
	if raw, ok := object["host_stack"]; ok {
		if _, e := hoststack.ParseStatus(raw); e != nil {
			return Node{}, ErrInvalid
		}
	}
	// OPS-05 K3: the optional node trust-set report is read strictly when its
	// version is one this release knows (a malformed one refuses the
	// heartbeat). A report of another version is stored and counts as "not
	// staged" for the node CA cut-over, so a newer agent never loses its
	// heartbeat on an older control plane (INS-01 §7.5).
	if raw, ok := object[nodepki.NodeCATrustCapability]; ok {
		if _, e := nodepki.ParseNodeCATrustReport(raw); e != nil && !errors.Is(e, nodepki.ErrUnknownNodeCATrustReport) {
			return Node{}, ErrInvalid
		}
	}
	// REL-05 A2: the optional security epoch report (securityepoch.CapabilityKey)
	// is stored like any other capability and never refuses a heartbeat, so a newer
	// agent's report form cannot cut a node off. Its readers use
	// securityepoch.ParseReport and count a value they cannot read as unknown.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Node{}, err
	}
	defer tx.Rollback()
	id, _, status, fingerprint, err := lockIdentity(ctx, tx, leaf)
	if err != nil {
		return Node{}, err
	}
	if want != nil && (id != want.node || status != "active" || !bytes.Equal(fingerprint, want.certificate[:])) {
		return Node{}, ErrUnauthorized
	}
	var previous int64
	var slot []byte
	if err = tx.QueryRowContext(ctx, "SELECT last_sequence,upgrade_heartbeat FROM nodes WHERE id=$1", id).Scan(&previous, &slot); err != nil {
		return Node{}, err
	}
	if seq <= previous {
		return Node{}, ErrStaleSequence
	}
	// Missing generation invalidates a prior qualification, including old agents.
	changed, err := tx.ExecContext(ctx, `UPDATE nodes SET qualification_epoch=qualification_epoch+1,qualification_id=NULL,qualification_valid_until=NULL,reported_generation=$2 WHERE id=$1 AND reported_generation IS DISTINCT FROM $2::text`, id, generation)
	if err != nil {
		return Node{}, err
	}
	generationChanges, err := changed.RowsAffected()
	if err != nil {
		return Node{}, err
	}
	var n Node
	var caps []byte
	var heartbeat time.Time
	_, err = tx.ExecContext(ctx, `UPDATE nodes SET last_sequence=$2,last_heartbeat_at=clock_timestamp(),capabilities=$3 WHERE id=$1`, id, seq, string(capabilities))
	if err != nil {
		return Node{}, err
	}
	err = tx.QueryRowContext(ctx, `SELECT id,pool,state,last_sequence,capabilities,last_heartbeat_at,cert_not_after,linux_smoke_current,artifact_policy_approved,readiness_scope FROM node_inventory WHERE id=$1`, id).Scan(&n.ID, &n.Pool, &n.State, &n.Sequence, &caps, &heartbeat, &n.ExpiresAt, &n.LinuxSmokeCurrent, &n.ArtifactPolicyApproved, &n.ReadinessScope)
	if err != nil {
		return Node{}, err
	}
	n.Capabilities = caps
	n.LastHeartbeat = &heartbeat
	if slot != nil {
		next := confirmPost(slot, previous, status, fingerprint, leaf, n, capabilities, generation, object["service_upgrade"])
		if _, err = tx.ExecContext(ctx, "UPDATE nodes SET upgrade_heartbeat=$2 WHERE id=$1", id, next); err != nil {
			return Node{}, err
		}
	}
	// Issuance checks the current generation under this same node lock.
	// An unchanged heartbeat cannot invalidate a grant. Avoid scanning
	// history or acquiring the audit head on ordinary liveness updates.
	var events []audit.Event
	if generationChanges != 0 {
		events, err = upgradeevents.VoidGeneration(ctx, tx, id, generation)
		if err != nil {
			return Node{}, err
		}
	}
	if want != nil {
		if err = want.check(ctx, tx, n, capabilities); err != nil {
			return Node{}, err
		}
	}
	if len(events) == 0 {
		err = tx.Commit()
	} else {
		err = audit.RecordAndCommit(ctx, tx, events...)
	}
	if err != nil {
		return Node{}, err
	}
	return n, nil
}

// List returns the whole inventory when it has at most MaxNodePage nodes and is
// unavailable otherwise; larger inventories must use ListPage.
func (s *Store) List(ctx context.Context, actor string) ([]Node, error) {
	nodes, more, err := s.listNodes(ctx, actor, "", MaxNodePage)
	if err != nil {
		return nil, err
	}
	if more {
		return nil, ErrUnavailable
	}
	return nodes, nil
}
func (s *Store) Revoke(ctx context.Context, actor, nodeID string) error {
	return s.RevokeWithReason(ctx, actor, nodeID, "")
}

// RevokeWithReason is RevokeNode without accepting a checkpoint hold leak.
func (s *Store) RevokeWithReason(ctx context.Context, actor, nodeID, reason string) error {
	_, err := s.RevokeNode(ctx, actor, nodeID, RevokeRequest{Reason: reason})
	return err
}

// RevokeResult reports what a revoke recorded. Leak is set only when this
// revoke left checkpoint holds charged on the node (CKP-104).
type RevokeResult struct {
	Leak *CheckpointHoldLeak `json:"checkpoint_hold_leak,omitempty"`
}

// CheckpointHoldLeak is the node_revoke_checkpoint_holds record of a revoke:
// the basis (HoldLeakAccepted or HoldLeakCompromised) and the holds left.
type CheckpointHoldLeak struct {
	Basis   string                `json:"basis"`
	Count   int64                 `json:"checkpoint_holds"`
	DiskMiB int64                 `json:"checkpoint_hold_disk_mib"`
	Holds   []CheckpointHoldCount `json:"holds"`
}

// RevokeNode revokes a node and records node.revoke (SEC-07) with the
// administrator, the node's previous state and the optional reason code
// (audit.NodeRevokeReasons), in the same transaction. Revoking a node that is
// already revoked changes nothing and records nothing.
//
// A first revoke counts the node's checkpoint holds (CheckpointHoldQueries)
// under the node row lock. While any remain it is refused with
// CheckpointHoldsError, unless the request accepts the leak or the reason is
// compromised (CKP-104, owner decision 2026-12-05: a compromised node is
// never kept live for its holds). A revoke admitted with holds writes one
// immutable node_revoke_checkpoint_holds row and names the basis and the
// counts in node.revoke. The holds stay charged.
func (s *Store) RevokeNode(ctx context.Context, actor, nodeID string, r RevokeRequest) (RevokeResult, error) {
	if r.Reason != "" && !slices.Contains(audit.NodeRevokeReasons, r.Reason) {
		return RevokeResult{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RevokeResult{}, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return RevokeResult{}, err
	}
	var previous string
	var revoked bool
	err = tx.QueryRowContext(ctx, "SELECT state,revoked_at IS NOT NULL FROM nodes WHERE id=$1 FOR UPDATE", nodeID).Scan(&previous, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return RevokeResult{}, ErrUnavailable
	}
	if err != nil {
		return RevokeResult{}, err
	}
	if revoked {
		if _, err = tx.ExecContext(ctx, "UPDATE nodes SET state='Revoked' WHERE id=$1", nodeID); err != nil {
			return RevokeResult{}, err
		}
		return RevokeResult{}, tx.Commit()
	}
	holds, err := nodeCheckpointHolds(ctx, tx, nodeID)
	if err != nil {
		return RevokeResult{}, err
	}
	var result RevokeResult
	if count, disk := totalHolds(holds); count > 0 {
		basis := HoldLeakAccepted
		switch {
		case r.Reason == audit.RevokeCompromised:
			basis = HoldLeakCompromised
		case !r.AcceptCheckpointHoldLeak:
			return RevokeResult{}, &CheckpointHoldsError{NodeID: nodeID, Holds: holds}
		}
		result.Leak = &CheckpointHoldLeak{Basis: basis, Count: count, DiskMiB: disk, Holds: holds}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE nodes SET state='Revoked',revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE id=$1", nodeID); err != nil {
		return RevokeResult{}, err
	}
	if l := result.Leak; l != nil {
		by := map[string]CheckpointHoldCount{}
		for _, h := range l.Holds {
			by[h.Kind] = h
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO node_revoke_checkpoint_holds(node_id,basis,actor_id,checkpoint_holds,checkpoint_disk_mib,cold_source_holds,cold_source_disk_mib,resume_copy_holds,resume_copy_disk_mib) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			nodeID, l.Basis, actor, by["checkpoint"].Count, by["checkpoint"].DiskMiB, by["cold_source"].Count, by["cold_source"].DiskMiB, by["resume_copy"].Count, by["resume_copy"].DiskMiB); err != nil {
			return RevokeResult{}, err
		}
	}
	// Revoking a node withdraws its live publication credential holder rows
	// in the same transaction (SNP-06/SNP-13 S1). The bucket credential itself
	// stays valid at the provider until it is rotated.
	withdrawn, err := tx.ExecContext(ctx, "UPDATE snapshot_publication_credential_holders SET revoked_by=$2,revoked_at=clock_timestamp() WHERE node_id=$1 AND revoked_at IS NULL", nodeID, actor)
	if err != nil {
		return RevokeResult{}, err
	}
	holders, err := withdrawn.RowsAffected()
	if err != nil {
		return RevokeResult{}, err
	}
	event := audit.Admin(actor, "node.revoke", audit.OutcomeSucceeded).Target("", nodeID).Reason(r.Reason).With("previous_state", previous)
	if holders > 0 {
		event = event.With("holders_withdrawn", holders)
	}
	if l := result.Leak; l != nil {
		event = event.With("checkpoint_hold_leak", l.Basis, "checkpoint_holds", l.Count, "checkpoint_hold_disk_mib", l.DiskMiB)
	}
	return result, audit.RecordAndCommit(ctx, tx, event)
}

// SharesDatabase verifies that an optional heartbeat reader uses the
// enrollment pool without exposing the underlying database handle.
func (s *Store) SharesDatabase(db *sql.DB) bool { return s != nil && db != nil && s.db == db }
