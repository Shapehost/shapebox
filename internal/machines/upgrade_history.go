package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// This is the outer canonical row consumed by serviceinstall. Keep the
// envelope opaque except for its database projections. Signature, complete
// wire schema, independent head and consumed grant checks belong to that
// verifier. request_sha256 binds the original caller inputs separately and
// is checked against the signed v1 payload and pinned installation by
// replayUpgrade and ReadUpgradeIssuerSnapshot.
type upgradeHistoryEntry struct {
	Sequence         int             `json:"sequence"`
	Parent           string          `json:"parent_sha256"`
	AdminID          string          `json:"admin_id"`
	RequestKeySHA256 string          `json:"request_key_sha256"`
	Authorization    json.RawMessage `json:"authorization"`
}

func upgradeHistoryHash(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// readUpgradeHistory requires the caller's consistent snapshot or locked
// issuer head and independently pinned installation and execution key.
// It returns exact database bytes for an independent review. An initialized
// empty history returns an explicit empty slice. No failure returns a prefix.
func readUpgradeHistory(ctx context.Context, tx *sql.Tx, node, install, key string) ([]string, error) {
	if !commandID.MatchString(node) || !commandHash.MatchString(install) || !commandHash.MatchString(key) {
		return nil, ErrInvalid
	}
	if err := checkUpgradeIntegrity(ctx, tx); err != nil {
		return nil, err
	}
	var count, remaining int
	var head string
	var last sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT sequence,canonical_bytes,encode(head_sha256,'hex'),last_issued_at
 FROM node_upgrade_heads WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') AND key_id=decode($3,'hex')`, node, install, key).Scan(&count, &remaining, &head, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if count < 0 || count > 1024 || remaining < 0 || remaining > 16<<20 || last.Valid != (count > 0) {
		return nil, ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `SELECT u.sequence,encode(u.parent_sha256,'hex'),u.admin_id,encode(u.request_key_sha256,'hex'),
 u.canonical_entry,u.envelope,encode(u.envelope_sha256,'hex'),u.grant_id,encode(u.generation_sha256,'hex'),
 encode(u.manifest_sha256,'hex'),u.policy_id,u.issued_at,u.expires_at,o.sequence IS NOT NULL
 FROM node_service_upgrades u LEFT JOIN node_upgrade_outcomes o USING(node_id,install_receipt_sha256,sequence)
 WHERE u.node_id=$1 AND u.install_receipt_sha256=decode($2,'hex') ORDER BY u.sequence LIMIT 1025`, node, install)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	parent := upgradeHistoryHash([]byte("linux_node_service_upgrade_issuer/v1\x00" + node + install))
	out := make([]string, 0, count)
	var prior time.Time
	for rows.Next() {
		var entry upgradeHistoryEntry
		var raw, envelope []byte
		var digest, id, generation, manifest, policy string
		var issued, expires time.Time
		var hasOutcome bool
		if err := rows.Scan(&entry.Sequence, &entry.Parent, &entry.AdminID, &entry.RequestKeySHA256, &raw, &envelope, &digest, &id, &generation, &manifest, &policy, &issued, &expires, &hasOutcome); err != nil {
			return nil, err
		}
		if !hasOutcome || len(out) >= count || entry.Sequence != len(out)+1 || entry.Parent != parent ||
			!commandID.MatchString(entry.AdminID) || !commandHash.MatchString(entry.RequestKeySHA256) || entry.RequestKeySHA256 == upgradeHistoryHash(nil) ||
			len(raw) == 0 || len(raw) > remaining || len(raw) > 16384 || len(envelope) == 0 || len(envelope) > 16384 || upgradeHistoryHash(envelope) != digest ||
			issued.Before(prior) || !issued.Before(expires) || expires.After(issued.Add(30*time.Minute)) {
			return nil, ErrConflict
		}
		var stored upgradeHistoryEntry
		if json.Unmarshal(raw, &stored) != nil || !bytes.Equal(stored.Authorization, envelope) {
			return nil, ErrConflict
		}
		entry.Authorization = envelope
		canonical, err := json.Marshal(entry)
		if err != nil || !bytes.Equal(canonical, raw) {
			return nil, ErrConflict
		}
		var projection struct {
			Payload struct {
				ID         string    `json:"id"`
				Key        string    `json:"key_id"`
				Node       string    `json:"node_id"`
				Generation string    `json:"generation_sha256"`
				Manifest   string    `json:"manifest_sha256"`
				Policy     string    `json:"policy_id"`
				IssuedAt   time.Time `json:"issued_at"`
				ExpiresAt  time.Time `json:"expires_at"`
			} `json:"payload"`
		}
		// The v1 envelope uses the same lower-case, non-null object
		// grammar as assignment evidence. Reject ambiguous projections
		// before encoding/json can merge duplicate keys or case aliases.
		if !assignmentObject(envelope) || json.Unmarshal(envelope, &projection) != nil {
			return nil, ErrConflict
		}
		p := projection.Payload
		if p.ID != id || p.Key != key || p.Node != node || p.Generation != generation || p.Manifest != manifest ||
			p.Policy != policy || !p.IssuedAt.Equal(issued) || !p.ExpiresAt.Equal(expires) {
			return nil, ErrConflict
		}
		remaining -= len(raw)
		parent = upgradeHistoryHash(raw)
		prior = issued
		out = append(out, string(raw))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) != count || remaining != 0 || parent != head || !prior.Equal(last.Time) {
		return nil, ErrConflict
	}
	return out, nil
}
