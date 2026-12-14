package machines

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// upgradeAppendHead identifies the authenticated installation, active
// execution key and independently verified history immediately before append.
type upgradeAppendHead struct {
	InstallSHA256, KeyID, PublicKey, HeadSHA256 string
	Sequence, CanonicalBytes                    int
}

// appendUpgrade consumes the caller's transaction on all paths. The caller
// has resolved retries, locked and reviewed the installation history, and
// assessed the exact release, generation and policy in this transaction.
// It supplies the signed decision and the canonical caller-input digest.
// Preserve named uniqueness errors so the caller can retry from the original
// administrator check. Never expose candidate bytes on a failed commit.
func (l upgradeMaintenanceLock) appendUpgrade(ctx context.Context, prior upgradeAppendHead, requestKey, requestSHA256 string, signed upgradegrant.Envelope, reviewUntil time.Time) ([]byte, error) {
	if l.tx == nil {
		return nil, ErrInvalid
	}
	defer l.tx.Rollback()
	p := signed.Payload
	// A lock wait must not extend an installation observation or the
	// certificate safety margin, even when the grant outlives both.
	if p.ExpiresAt.Before(reviewUntil) {
		reviewUntil = p.ExpiresAt
	}
	if !l.hasCapacity || !commandID.MatchString(l.actor) || !commandID.MatchString(l.node) || l.node != p.NodeID ||
		!text(requestKey, 256) || !commandHash.MatchString(requestSHA256) || !commandHash.MatchString(prior.InstallSHA256) ||
		!commandHash.MatchString(prior.HeadSHA256) || !commandHash.MatchString(prior.KeyID) ||
		p.KeyID != prior.KeyID || !verifyAppendEnvelope(signed, prior.PublicKey) {
		return nil, ErrInvalid
	}
	bound, err := upgradeEnvelopeRequestDigest(p, prior.InstallSHA256)
	if err != nil || bound != requestSHA256 {
		return nil, ErrConflict
	}
	if prior.Sequence < 0 || prior.Sequence >= 1024 || prior.CanonicalBytes < 0 || prior.CanonicalBytes >= 16<<20 {
		return nil, ErrConflict
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		return nil, err
	}
	entry := upgradeHistoryEntry{Sequence: prior.Sequence + 1, Parent: prior.HeadSHA256, AdminID: l.actor, RequestKeySHA256: upgradeHistoryHash([]byte(requestKey)), Authorization: raw}
	canonical, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	if len(canonical) > 16384 || len(canonical) > 16<<20-prior.CanonicalBytes {
		return nil, ErrConflict
	}
	var seq int
	err = l.tx.QueryRowContext(ctx, `INSERT INTO node_service_upgrades(node_id,install_receipt_sha256,sequence,grant_id,admin_id,
 request_key_sha256,request_sha256,parent_sha256,canonical_entry,envelope,envelope_sha256,
 generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 SELECT node_id,install_receipt_sha256,sequence+1,$7,$8,decode($9,'hex'),decode($10,'hex'),head_sha256,
 $11,$12,sha256($12),decode($13,'hex'),decode($14,'hex'),$15,$16,$17
 FROM node_upgrade_heads
 WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') AND key_id=decode($3,'hex')
 AND sequence=$4 AND canonical_bytes=$5 AND head_sha256=decode($6,'hex')
 AND (last_issued_at IS NULL OR last_issued_at<=$16)
 RETURNING sequence`, l.node, prior.InstallSHA256, prior.KeyID, prior.Sequence, prior.CanonicalBytes, prior.HeadSHA256,
		p.ID, l.actor, entry.RequestKeySHA256, requestSHA256, canonical, raw, p.GenerationSHA256, p.ManifestSHA256, p.PolicyID, p.IssuedAt, p.ExpiresAt).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if _, err = l.tx.ExecContext(ctx, `INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
 VALUES ($1,decode($2,'hex'),$3)`, l.node, prior.InstallSHA256, seq); err != nil {
		return nil, err
	}
	var advanced int
	err = l.tx.QueryRowContext(ctx, `UPDATE node_upgrade_heads
 SET sequence=sequence+1,head_sha256=decode($7,'hex'),canonical_bytes=canonical_bytes+$8,last_issued_at=$9
 WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') AND key_id=decode($3,'hex')
 AND sequence=$4 AND canonical_bytes=$5 AND head_sha256=decode($6,'hex')
 AND $9::timestamptz<=clock_timestamp() AND clock_timestamp()<$10::timestamptz
 RETURNING sequence`, l.node, prior.InstallSHA256, prior.KeyID, prior.Sequence, prior.CanonicalBytes, prior.HeadSHA256, upgradeHistoryHash(canonical), len(canonical), p.IssuedAt, p.ExpiresAt).Scan(&advanced)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if advanced != seq || seq != entry.Sequence {
		return nil, ErrConflict
	}
	artifacts, err := json.Marshal(p.Artifacts)
	if err != nil {
		return nil, err
	}
	event := audit.Admin(l.actor, "node.upgrade.authorize", audit.OutcomeSucceeded).Target("", l.node).With(
		"authorization_sha256", upgradeHistoryHash(raw), "class", p.Class, "generation_sha256", p.GenerationSHA256,
		"target_artifacts_sha256", upgradeHistoryHash(artifacts), "expires_at", p.ExpiresAt.Format(time.RFC3339Nano))
	if err := audit.RecordAndCommit(ctx, l.tx, event.WithCommitWindow(p.IssuedAt, reviewUntil)); err != nil {
		if errors.Is(err, audit.ErrCommitWindow) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return raw, nil
}

// verifyAppendEnvelope checks the signed statement, including the precision
// retained by PostgreSQL. Historical replays need no new lifetime.
func verifyAppendEnvelope(signed upgradegrant.Envelope, publicKey string) bool {
	p := signed.Payload
	if len(publicKey) != base64.RawURLEncoding.EncodedLen(ed25519.PublicKeySize) ||
		len(signed.Signature) != base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize) ||
		!commandHash.MatchString(p.KeyID) || executiongrant.KeyIDFor(publicKey) != p.KeyID ||
		!commandID.MatchString(p.ID) || !commandID.MatchString(p.NodeID) || !commandID.MatchString(p.PolicyID) ||
		p.Version != 1 || p.Class != "ii" || !p.UpgradeAllowed || p.MaintenanceMode != NodeModeCordoned ||
		p.StoppedMachines < 0 || p.StoppedMachines > MaxMaintenancePlanMachines || p.CPSchemaVersion < 1 || p.CPSchemaVersion > 9999 ||
		!p.Artifacts.Valid() || !commandHash.MatchString(p.GenerationSHA256) || !commandHash.MatchString(p.ManifestSHA256) ||
		p.IssuedAt.IsZero() || p.IssuedAt.Year() < 1 || !p.ExpiresAt.After(p.IssuedAt) || p.ExpiresAt.Sub(p.IssuedAt) > 30*time.Minute ||
		p.IssuedAt.Location() != time.UTC || p.ExpiresAt.Location() != time.UTC ||
		p.IssuedAt.Nanosecond()%1000 != 0 || p.ExpiresAt.Nanosecond()%1000 != 0 {
		return false
	}
	if p.PreviousRelease != "" {
		if order, err := release.CompareVersions(p.PreviousRelease, p.CPRelease); err != nil || order >= 0 {
			return false
		}
	} else if _, err := release.CompareVersions(p.CPRelease, p.CPRelease); err != nil {
		return false
	}
	pub, _ := base64.RawURLEncoding.DecodeString(publicKey) // KeyIDFor checked canonical encoding and size.
	sig, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil || base64.RawURLEncoding.EncodeToString(sig) != signed.Signature {
		return false
	}
	payload, err := json.Marshal(p)
	return err == nil && ed25519.Verify(pub, append([]byte(upgradegrant.Domain), payload...), sig)
}

func upgradeEnvelopeRequestDigest(p upgradegrant.Payload, installSHA256 string) (string, error) {
	lifetime := p.ExpiresAt.Sub(p.IssuedAt)
	if lifetime%time.Second != 0 || lifetime < time.Second || lifetime > 30*time.Minute {
		return "", ErrInvalid
	}
	return (upgradeIssueRequest{NodeID: p.NodeID, InstallSHA256: installSHA256, GenerationSHA256: p.GenerationSHA256, ManifestSHA256: p.ManifestSHA256, PolicyID: p.PolicyID, ValiditySeconds: int(lifetime / time.Second)}).digest()
}
