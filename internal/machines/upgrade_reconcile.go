package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Independently verified terminal attempts, in node journal order. The
// caller authenticates the complete journal and current head under lock.
// Expiry and invalidation on the control plane cannot prove non-use.
type upgradeRestoreJournal struct {
	NodeID, InstallSHA256, HeadSHA256 string
	PendingResolved                   bool
	Attempts                          []upgradeRestoreAttempt
}

type upgradeRestoreAttempt struct {
	GrantID, EnvelopeSHA256, ParentSHA256, ReceiptSHA256 string
}

// Counts are diagnostic only. ConsumedUnreported is a subset of the three
// unreported buckets. Even a matching report does not authorize issuance.
type upgradeRestoreCounts struct {
	Reported, Unreported, UnreportedVoided, UnreportedExpired int
	ConsumedUnreported                                        int
}

func (j upgradeRestoreJournal) consumed(node string, pin upgradeAppendHead) (map[string]upgradeRestoreAttempt, error) {
	if !commandID.MatchString(node) || j.NodeID != node || !commandHash.MatchString(j.InstallSHA256) || j.InstallSHA256 != pin.InstallSHA256 ||
		!j.PendingResolved || j.Attempts == nil || pin.Sequence < 0 || pin.Sequence > 1024 || len(j.Attempts) > pin.Sequence ||
		pin.CanonicalBytes < 0 || pin.CanonicalBytes > 16<<20 || !commandHash.MatchString(pin.HeadSHA256) ||
		len(pin.PublicKey) != base64.RawURLEncoding.EncodedLen(ed25519.PublicKeySize) || pin.KeyID == "" || executiongrant.KeyIDFor(pin.PublicKey) != pin.KeyID {
		return nil, ErrConflict
	}
	used := make(map[string]upgradeRestoreAttempt, len(j.Attempts))
	ids := make(map[string]bool)
	head := j.InstallSHA256
	seen := map[string]bool{head: true}
	for _, a := range j.Attempts {
		if !commandID.MatchString(a.GrantID) || ids[a.GrantID] || !commandHash.MatchString(a.EnvelopeSHA256) ||
			used[a.EnvelopeSHA256].GrantID != "" || a.ParentSHA256 != head || !commandHash.MatchString(a.ReceiptSHA256) || seen[a.ReceiptSHA256] {
			return nil, ErrConflict
		}
		used[a.EnvelopeSHA256], ids[a.GrantID] = a, true
		head = a.ReceiptSHA256
		seen[head] = true
	}
	if head != j.HeadSHA256 {
		return nil, ErrConflict
	}
	return used, nil
}

// reconcileUpgradeRestore compares one restored installation in either
// restore mode. Supply an independently witnessed issuer pin and a trusted
// source verification key. Never supply a compromised key or derive pins
// from this database. Cancel ctx if either protected observation lapses.
// A successful snapshot says nothing about omitted installations, current
// authority, unreported grant delivery or future writes.
func reconcileUpgradeRestore(ctx context.Context, db *sql.DB, node string, pin upgradeAppendHead, journal upgradeRestoreJournal) (upgradeRestoreCounts, error) {
	return compareUpgradeRestore(ctx, db, nil, []upgradeRestoreInstallation{{node, pin, journal}})
}

func reconcileUpgradeRestoreTx(ctx context.Context, tx *sql.Tx, node string, pin upgradeAppendHead, used map[string]upgradeRestoreAttempt) (upgradeRestoreCounts, error) {
	var zero upgradeRestoreCounts
	entries, err := readUpgradeHistory(ctx, tx, node, pin.InstallSHA256, pin.KeyID)
	if err != nil {
		return zero, err
	}
	if len(entries) != pin.Sequence {
		return zero, ErrConflict
	}
	// The issuer digest binds the immutable entries, not the mutable
	// outcomes. Compare the latter separately to node receipt evidence.
	rows, err := tx.QueryContext(ctx, `SELECT o.sequence,encode(u.request_sha256,'hex'),
 o.voided_at IS NOT NULL,o.expired_at IS NOT NULL,o.reported_at IS NOT NULL,
 COALESCE(encode(o.report_sha256,'hex'),''), COALESCE(encode(sha256(o.receipt),'hex'),''),
 COALESCE(o.authorization_state,''),
 (o.voided_at IS NULL OR (o.voided_at>=u.issued_at AND o.voided_at<u.expires_at))
 AND (o.expired_at IS NULL OR o.expired_at>=u.expires_at)
 AND (o.reported_at IS NULL OR o.reported_at>=u.issued_at)
 AND GREATEST(u.issued_at,o.voided_at,o.expired_at,o.reported_at)<=pg_catalog.statement_timestamp()
 FROM node_upgrade_outcomes o LEFT JOIN node_service_upgrades u USING(node_id,install_receipt_sha256,sequence)
 WHERE o.node_id=$1 AND o.install_receipt_sha256=decode($2,'hex') ORDER BY o.sequence LIMIT 1025`, node, pin.InstallSHA256)
	if err != nil {
		return zero, err
	}
	defer rows.Close()
	var counts upgradeRestoreCounts
	head := upgradeHistoryHash([]byte("linux_node_service_upgrade_issuer/v1\x00" + node + pin.InstallSHA256))
	total, n := 0, 0
	for rows.Next() {
		if err := upgradeRestoreDeadline(ctx); err != nil {
			return zero, err
		}
		var seq int
		var request, report, receipt, state string
		var voided, expired, reported, coherent bool
		if err := rows.Scan(&seq, &request, &voided, &expired, &reported, &report, &receipt, &state, &coherent); err != nil {
			return zero, err
		}
		if !coherent || n >= len(entries) || seq != n+1 || voided && expired {
			return zero, ErrConflict
		}
		raw := []byte(entries[n])
		var entry upgradeHistoryEntry
		var grant upgradegrant.Envelope
		if json.Unmarshal(raw, &entry) != nil || json.Unmarshal(entry.Authorization, &grant) != nil || !verifyAppendEnvelope(grant, pin.PublicKey) {
			return zero, ErrConflict
		}
		canonical, err := json.Marshal(grant)
		if err != nil || !bytes.Equal(canonical, entry.Authorization) {
			return zero, ErrConflict
		}
		digest, err := upgradeEnvelopeRequestDigest(grant.Payload, pin.InstallSHA256)
		if err != nil || digest != request {
			return zero, ErrConflict
		}
		hash := upgradeHistoryHash(entry.Authorization)
		attempt, consumed := used[hash]
		if consumed && attempt.GrantID != grant.Payload.ID {
			return zero, ErrConflict
		}
		delete(used, hash)
		if reported {
			want := "open"
			if voided {
				want = "voided"
			}
			if !consumed || state != want || report != receipt || receipt != attempt.ReceiptSHA256 {
				return zero, ErrConflict
			}
			counts.Reported++
		} else {
			if state != "" || report != "" || receipt != "" {
				return zero, ErrConflict
			}
			if consumed {
				counts.ConsumedUnreported++
			}
			switch {
			case voided:
				counts.UnreportedVoided++
			case expired:
				counts.UnreportedExpired++
			default:
				counts.Unreported++
			}
		}
		n++
		total += len(raw)
		head = upgradeHistoryHash(raw)
	}
	if err := rows.Err(); err != nil {
		return zero, err
	}
	if n != pin.Sequence || total != pin.CanonicalBytes || head != pin.HeadSHA256 || len(used) != 0 {
		return zero, ErrConflict
	}
	if err := upgradeRestoreDeadline(ctx); err != nil {
		return zero, err
	}
	return counts, nil
}
