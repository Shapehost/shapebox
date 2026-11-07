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
	"strings"
	"time"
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
}

func NewStore(db *sql.DB, issuer Issuer) *Store { return &Store{db: db, issuer: issuer} }

type Ticket struct {
	ID        string    `json:"id"`
	Pool      string    `json:"pool"`
	ExpiresAt time.Time `json:"expires_at"`
	Token     string    `json:"-"`
}
type Identity struct {
	NodeID         string    `json:"node_id"`
	Pool           string    `json:"pool"`
	CertificatePEM []byte    `json:"certificate_pem"`
	CAPEM          []byte    `json:"ca_pem"`
	ExpiresAt      time.Time `json:"expires_at"`
}
type Node struct {
	LinuxSmokeCurrent bool            `json:"linux_smoke_current"`
	ID                string          `json:"id"`
	Pool              string          `json:"pool"`
	State             string          `json:"state"`
	Sequence          int64           `json:"sequence"`
	Capabilities      json.RawMessage `json:"capabilities"`
	LastHeartbeat     *time.Time      `json:"last_heartbeat"`
	ExpiresAt         time.Time       `json:"certificate_expires_at"`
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
	err = tx.QueryRowContext(ctx, "SELECT id,pool,expires_at,requested_ttl_seconds FROM enrollment_tickets WHERE issuer_user_id=$1 AND idempotency_key=$2", actor, key).Scan(&t.ID, &t.Pool, &t.ExpiresAt, &seconds)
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
	t.Pool = pool
	err = tx.QueryRowContext(ctx, `INSERT INTO enrollment_tickets(id,pool,issuer_user_id,idempotency_key,requested_ttl_seconds,token_hash,expires_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp()+($5::bigint*interval '1 second')) RETURNING expires_at`, t.ID, pool, actor, key, int64(ttl/time.Second), hash).Scan(&t.ExpiresAt)
	if err != nil {
		return Ticket{}, err
	}
	if err = tx.Commit(); err != nil {
		return Ticket{}, err
	}
	return t, nil
}
func (s *Store) Redeem(ctx context.Context, raw string, csrPEM []byte) (Identity, error) {
	hash, err := tokenHash(raw)
	if err != nil {
		return Identity{}, err
	}
	if len(csrPEM) > 16384 {
		return Identity{}, ErrInvalid
	}
	block, rest := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return Identity{}, ErrInvalid
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return Identity{}, ErrInvalid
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
	var consumed, expired bool
	var nodeID sql.NullString
	var previous, certPEM, caPEM []byte
	err = tx.QueryRowContext(ctx, `SELECT pool,consumed_at IS NOT NULL,expires_at<=clock_timestamp(),node_id,csr_sha256,certificate_pem,ca_pem FROM enrollment_tickets WHERE id=$1`, id).Scan(&pool, &consumed, &expired, &nodeID, &previous, &certPEM, &caPEM)
	if err != nil {
		return Identity{}, err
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
	newID, err := randomID()
	if err != nil {
		return Identity{}, err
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
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://agents-cloud/nodes/"+newID {
		return Identity{}, ErrInvalid
	}
	fingerprint := sha256.Sum256(leaf.Raw)
	_, err = tx.ExecContext(ctx, `INSERT INTO nodes(id,pool,state,cert_serial,cert_fingerprint,cert_not_before,cert_not_after) VALUES($1,$2,'Validating',$3,$4,$5,$6)`, newID, pool, leaf.SerialNumber.String(), fingerprint[:], leaf.NotBefore, leaf.NotAfter)
	if err != nil {
		return Identity{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status) VALUES($1,$2,$3,$4,$5,$6,'active')`, fingerprint[:], newID, leaf.SerialNumber.String(), certPEM, leaf.NotBefore, leaf.NotAfter)
	if err != nil {
		return Identity{}, err
	}
	var consumedID string
	err = tx.QueryRowContext(ctx, `UPDATE enrollment_tickets SET consumed_at=clock_timestamp(),node_id=$2,csr_sha256=$3,certificate_pem=$4,ca_pem=$5,certificate_der=$6 WHERE id=$1 AND expires_at>clock_timestamp() AND consumed_at IS NULL RETURNING id`, id, newID, csrHash[:], certPEM, caPEM, leaf.Raw).Scan(&consumedID)
	if errors.Is(err, sql.ErrNoRows) {
		return Identity{}, ErrUnavailable
	}
	if err != nil {
		return Identity{}, err
	}
	if err = tx.Commit(); err != nil {
		return Identity{}, err
	}
	return Identity{newID, pool, certPEM, caPEM, leaf.NotAfter}, nil
}
func (s *Store) Heartbeat(ctx context.Context, leaf *x509.Certificate, seq int64, capabilities json.RawMessage) (Node, error) {
	if leaf == nil || len(leaf.Raw) == 0 || seq <= 0 || len(capabilities) > 16384 || !json.Valid(capabilities) {
		return Node{}, ErrInvalid
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(capabilities, &object) != nil || object == nil {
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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Node{}, err
	}
	defer tx.Rollback()
	id, _, _, _, err := lockIdentity(ctx, tx, leaf)
	if err != nil {
		return Node{}, err
	}
	var previous int64
	if err = tx.QueryRowContext(ctx, "SELECT last_sequence FROM nodes WHERE id=$1", id).Scan(&previous); err != nil {
		return Node{}, err
	}
	if seq <= previous {
		return Node{}, ErrStaleSequence
	}
	// Missing generation invalidates a prior qualification, including old agents.
	if _, err = tx.ExecContext(ctx, `UPDATE nodes SET qualification_epoch=qualification_epoch+1,qualification_id=NULL,qualification_valid_until=NULL,reported_generation=$2 WHERE id=$1 AND reported_generation IS DISTINCT FROM $2::text`, id, generation); err != nil {
		return Node{}, err
	}
	var n Node
	var caps []byte
	var heartbeat time.Time
	err = tx.QueryRowContext(ctx, `UPDATE nodes SET last_sequence=$2,last_heartbeat_at=clock_timestamp(),capabilities=$3 WHERE id=$1 RETURNING id,pool,state,last_sequence,capabilities,last_heartbeat_at,cert_not_after,COALESCE(qualification_id IS NOT NULL AND EXISTS(SELECT 1 FROM node_qualifications q WHERE q.id=nodes.qualification_id AND q.receipt->'host_generation'->>'preflight_policy_sha256' ~ '^[0-9a-f]{64}$' AND q.receipt->'evidence'->'storage' @> jsonb_build_object('mode','xfs_reflink_v1','probe_bytes',1048576,'clone_verified',true,'independent_writes',true,'reopened_verified',true,'root_image_cloned',true,'data_image_cloned',true,'source_images_unchanged',true)) AND qualification_valid_until>clock_timestamp() AND reported_generation IS NOT NULL,false)`, id, seq, string(capabilities)).Scan(&n.ID, &n.Pool, &n.State, &n.Sequence, &caps, &heartbeat, &n.ExpiresAt, &n.LinuxSmokeCurrent)
	if err != nil {
		return Node{}, err
	}
	n.Capabilities = caps
	n.LastHeartbeat = &heartbeat
	if err = tx.Commit(); err != nil {
		return Node{}, err
	}
	return n, nil
}
func (s *Store) List(ctx context.Context, actor string) ([]Node, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT id,pool,state,last_sequence,capabilities,last_heartbeat_at,cert_not_after,COALESCE(state='Validating' AND cert_not_after>clock_timestamp() AND last_heartbeat_at>clock_timestamp()-interval '2 minutes' AND qualification_id IS NOT NULL AND EXISTS(SELECT 1 FROM node_qualifications q WHERE q.id=nodes.qualification_id AND q.receipt->'host_generation'->>'preflight_policy_sha256' ~ '^[0-9a-f]{64}$' AND q.receipt->'evidence'->'storage' @> jsonb_build_object('mode','xfs_reflink_v1','probe_bytes',1048576,'clone_verified',true,'independent_writes',true,'reopened_verified',true,'root_image_cloned',true,'data_image_cloned',true,'source_images_unchanged',true)) AND qualification_valid_until>clock_timestamp() AND reported_generation IS NOT NULL,false) FROM nodes ORDER BY id LIMIT 1001")
	if err != nil {
		return nil, err
	}
	var nodes []Node
	for rows.Next() {
		var n Node
		var caps []byte
		var heartbeat sql.NullTime
		if err = rows.Scan(&n.ID, &n.Pool, &n.State, &n.Sequence, &caps, &heartbeat, &n.ExpiresAt, &n.LinuxSmokeCurrent); err != nil {
			rows.Close()
			return nil, err
		}
		n.Capabilities = caps
		if heartbeat.Valid {
			n.LastHeartbeat = &heartbeat.Time
		}
		nodes = append(nodes, n)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(nodes) > 1000 {
		return nil, ErrUnavailable
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if nodes == nil {
		nodes = []Node{}
	}
	return nodes, nil
}
func (s *Store) Revoke(ctx context.Context, actor, nodeID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = admin(ctx, tx, actor); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE nodes SET state='Revoked',revoked_at=COALESCE(revoked_at,clock_timestamp()) WHERE id=$1", nodeID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrUnavailable
	}
	return tx.Commit()
}
