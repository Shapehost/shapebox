package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Node publication journal retention (SNP-33 progress). A node keeps one
// journal record per publication it was handed; with no way to free one, a
// node that had journaled publicationLifetimeLimit identities refused every
// cancellation it had not journaled, on every poll. The node now asks the
// control plane to confirm a terminal record before it frees it. The
// confirmation is the immutable retirement row, accepted only when the
// publication is released (or canceled after dispatch) and its stored helper
// release receipt has the exact digest the node holds. Once the row exists,
// publicationLock refuses every node export request for the publication and
// database triggers freeze its state and receipts, so no later node work can
// need the freed record. Retirement frees no control-plane lifetime count.

// PublicationJournalRetirementRequest names the terminal journal record a
// node wants to free and the helper release receipt it holds for it.
type PublicationJournalRetirementRequest struct {
	PublicationID string                   `json:"publication_id"`
	CommandSHA256 string                   `json:"command_sha256"`
	Outcome       string                   `json:"outcome"`
	Receipt       hostruntime.ExportStatus `json:"receipt"`
}

// PublicationJournalRetirement is the control plane's confirmation.
type PublicationJournalRetirement struct {
	PublicationID string    `json:"publication_id"`
	CommandSHA256 string    `json:"command_sha256"`
	Outcome       string    `json:"outcome"`
	ReceiptSHA256 string    `json:"receipt_sha256"`
	RetiredAt     time.Time `json:"retired_at"`
}

// PublicationReceiptSHA256 is the digest the control plane stores for a
// helper release receipt (release_sha256): SHA-256 of its JSON encoding.
func PublicationReceiptSHA256(r hostruntime.ExportStatus) string {
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (in PublicationJournalRetirementRequest) valid() bool {
	r := in.Receipt
	want := map[string]string{"released": "verified", "canceled": "canceled"}[in.Outcome]
	return commandID.MatchString(in.PublicationID) && commandHash.MatchString(in.CommandSHA256) && want != "" && r.ValidFor(r.Command) && r.Command.PublicationID == in.PublicationID && r.Command.SHA256() == in.CommandSHA256 && r.State == "released" && r.Decision != nil && r.Decision.Outcome == want
}

// ValidFor reports whether a retirement confirms exactly this request.
func (v PublicationJournalRetirement) ValidFor(in PublicationJournalRetirementRequest) bool {
	return v.PublicationID == in.PublicationID && v.CommandSHA256 == in.CommandSHA256 && v.Outcome == in.Outcome && v.ReceiptSHA256 == PublicationReceiptSHA256(in.Receipt) && !v.RetiredAt.IsZero()
}

func publicationRetired(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	var retired bool
	e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM snapshot_publication_journal_retirements WHERE publication_id=$1)`, id).Scan(&retired)
	return retired, e
}

// RetirePublicationJournal confirms that a node may free its journal record.
// Exact replay returns the recorded confirmation; anything else that is not a
// settled outcome with the stored receipt conflicts and records nothing.
func (s *Store) RetirePublicationJournal(ctx context.Context, leaf *x509.Certificate, in PublicationJournalRetirementRequest) (PublicationJournalRetirement, bool, error) {
	var z PublicationJournalRetirement
	if !in.valid() {
		return z, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, false, e
	}
	defer tx.Rollback()
	p, e := publicationLockFor(ctx, tx, leaf, in.PublicationID, false, true)
	if e != nil {
		return z, false, e
	}
	c, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return z, false, e
	}
	if c.SHA256() != in.CommandSHA256 {
		return z, false, ErrConflict
	}
	raw, _ := json.Marshal(in.Receipt)
	sum := sha256.Sum256(raw)
	var old PublicationJournalRetirement
	var oldReceipt []byte
	e = tx.QueryRowContext(ctx, `SELECT publication_id,command_sha256,outcome,receipt_sha256,retired_at FROM snapshot_publication_journal_retirements WHERE publication_id=$1`, p.ID).Scan(&old.PublicationID, &old.CommandSHA256, &old.Outcome, &oldReceipt, &old.RetiredAt)
	if e == nil {
		if old.CommandSHA256 != in.CommandSHA256 || old.Outcome != in.Outcome || !bytes.Equal(oldReceipt, sum[:]) {
			return z, false, ErrConflict
		}
		old.ReceiptSHA256 = hex.EncodeToString(oldReceipt)
		old.RetiredAt = old.RetiredAt.UTC()
		return confirmedRelease(old, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return z, false, e
	}
	var stored []byte
	if in.Outcome == "released" {
		if p.State != "released" {
			return z, false, ErrConflict
		}
		if _, e = loadPublicationCompletion(ctx, tx, p, c, true); e != nil {
			return z, false, ErrConflict
		}
		e = tx.QueryRowContext(ctx, `SELECT release_sha256 FROM snapshot_publication_dispatch WHERE publication_id=$1`, p.ID).Scan(&stored)
	} else {
		if p.State != "canceled_dispatched" {
			return z, false, ErrConflict
		}
		if _, e = loadPublicationCancellationCompletion(ctx, tx, p, c, true); e != nil {
			return z, false, ErrConflict
		}
		e = tx.QueryRowContext(ctx, `SELECT release_sha256 FROM snapshot_publication_cancellations WHERE publication_id=$1`, p.ID).Scan(&stored)
	}
	if e != nil {
		return z, false, e
	}
	if !bytes.Equal(stored, sum[:]) {
		return z, false, ErrConflict
	}
	v := PublicationJournalRetirement{PublicationID: p.ID, CommandSHA256: in.CommandSHA256, Outcome: in.Outcome, ReceiptSHA256: hex.EncodeToString(sum[:])}
	if e = tx.QueryRowContext(ctx, `INSERT INTO snapshot_publication_journal_retirements(publication_id,node_id,command_sha256,outcome,receipt_sha256) VALUES($1,$2,$3,$4,$5) RETURNING retired_at`, p.ID, p.NodeID, in.CommandSHA256, in.Outcome, sum[:]).Scan(&v.RetiredAt); e != nil {
		return z, false, e
	}
	v.RetiredAt = v.RetiredAt.UTC()
	return confirmedRelease(v, false, tx.Commit())
}

// PublicationCancellationRefusalReasons is the closed set of typed reasons a
// node gives for not journaling a cancellation. It is also a metric label.
var PublicationCancellationRefusalReasons = []string{"node_journal_full"}

// PublicationCancellationRefusalRequest is the node's typed refusal of a
// cancellation it was handed but could not journal.
type PublicationCancellationRefusalRequest struct {
	Cancellation   PublicationCancellation `json:"cancellation"`
	Reason         string                  `json:"reason"`
	JournalRecords int                     `json:"journal_records"`
}

// PublicationCancellationRefusal is the current refusal of a canceling
// publication, shown to operators until the node drains the cancellation.
type PublicationCancellationRefusal struct {
	PublicationID     string    `json:"publication_id"`
	NodeID            string    `json:"node_id"`
	CancelOperationID string    `json:"cancel_operation_id"`
	Reason            string    `json:"reason"`
	JournalRecords    int       `json:"journal_records"`
	Refusals          int64     `json:"refusals"`
	FirstRefusedAt    time.Time `json:"first_refused_at"`
	LastRefusedAt     time.Time `json:"last_refused_at"`
}

// RefusePublicationCancellation records why the node did not journal a
// cancellation. The publication stays canceling: nothing is released, no
// operation changes, and the refusal grants no authority. NextPublication
// Cancellation then hands out unrefused cancellations first.
func (s *Store) RefusePublicationCancellation(ctx context.Context, leaf *x509.Certificate, in PublicationCancellationRefusalRequest) (PublicationCancellationRefusal, error) {
	var z PublicationCancellationRefusal
	c := in.Cancellation.Command
	if !in.Cancellation.ValidFor(c) || boundedEnum(in.Reason, PublicationCancellationRefusalReasons) != in.Reason || in.JournalRecords < 0 || in.JournalRecords > publicationLifetimeLimit {
		return z, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, e
	}
	defer tx.Rollback()
	p, e := publicationLock(ctx, tx, leaf, c.PublicationID, false)
	if e != nil {
		return z, e
	}
	stored, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return z, e
	}
	if stored.SHA256() != c.SHA256() || p.State != "canceling" {
		return z, ErrConflict
	}
	cancellation, e := loadPublicationCancellation(ctx, tx, p, c)
	if e != nil {
		return z, e
	}
	if !samePublicationCancellation(cancellation, in.Cancellation) {
		return z, ErrConflict
	}
	var drained bool
	if e = tx.QueryRowContext(ctx, `SELECT drained_completion IS NOT NULL FROM snapshot_publication_cancellations WHERE publication_id=$1`, p.ID).Scan(&drained); e != nil {
		return z, e
	}
	if drained {
		// The node journaled and drained it: a refusal is stale.
		return z, ErrConflict
	}
	v := PublicationCancellationRefusal{}
	e = tx.QueryRowContext(ctx, `INSERT INTO snapshot_publication_cancellation_refusals AS r(publication_id,node_id,cancel_operation_id,reason,journal_records,first_refused_at,last_refused_at) VALUES($1,$2,$3,$4,$5,clock_timestamp(),clock_timestamp())
 ON CONFLICT(publication_id) DO UPDATE SET reason=EXCLUDED.reason,journal_records=EXCLUDED.journal_records,refusals=r.refusals+1,last_refused_at=GREATEST(r.last_refused_at,EXCLUDED.last_refused_at) WHERE r.node_id=EXCLUDED.node_id AND r.cancel_operation_id=EXCLUDED.cancel_operation_id
 RETURNING publication_id,node_id,cancel_operation_id,reason,journal_records,refusals,first_refused_at,last_refused_at`, p.ID, p.NodeID, cancellation.CancelOperationID, in.Reason, in.JournalRecords).Scan(&v.PublicationID, &v.NodeID, &v.CancelOperationID, &v.Reason, &v.JournalRecords, &v.Refusals, &v.FirstRefusedAt, &v.LastRefusedAt)
	if errors.Is(e, sql.ErrNoRows) {
		return z, ErrConflict
	}
	if e != nil {
		return z, e
	}
	v.FirstRefusedAt, v.LastRefusedAt = v.FirstRefusedAt.UTC(), v.LastRefusedAt.UTC()
	return confirmedResult(v, tx.Commit())
}

// publicationCancellationRefusal returns the current refusal: the publication
// is canceling and its cancellation is not drained.
func publicationCancellationRefusal(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id string) (*PublicationCancellationRefusal, error) {
	var v PublicationCancellationRefusal
	e := q.QueryRowContext(ctx, `SELECT r.publication_id,r.node_id,r.cancel_operation_id,r.reason,r.journal_records,r.refusals,r.first_refused_at,r.last_refused_at FROM snapshot_publication_cancellation_refusals r JOIN snapshot_publications p ON p.id=r.publication_id AND p.node_id=r.node_id AND p.state='canceling' AND p.cancel_operation_id=r.cancel_operation_id JOIN snapshot_publication_cancellations c ON c.publication_id=r.publication_id AND c.cancel_operation_id=r.cancel_operation_id AND c.drained_completion IS NULL WHERE r.publication_id=$1`, id).Scan(&v.PublicationID, &v.NodeID, &v.CancelOperationID, &v.Reason, &v.JournalRecords, &v.Refusals, &v.FirstRefusedAt, &v.LastRefusedAt)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	v.FirstRefusedAt, v.LastRefusedAt = v.FirstRefusedAt.UTC(), v.LastRefusedAt.UTC()
	return &v, nil
}

// Stranded tombstones. The collection hand-out skips, without a write, a
// tombstone whose destination identity the collector does not report
// (SNP-09), and a revoked or silent collector asks for nothing. Such a
// tombstone shows no deferred_reason. publication-retention and the
// shapebox_publication_tombstones_stranded gauge derive the reason from
// the collector's last report (snapshot_publication_collector_reports).

// Stranded reasons derived from the collector's credential holder record
// under publication_collector_holders "enforce" (SNP-06/SNP-13 S3, design
// §3.2). They follow the report reasons, in this order.
const (
	StrandedNoCollectorHolder     = "no_collector_holder"
	StrandedCollectorNotHolder    = "collector_not_holder"
	StrandedCollectorRoleMismatch = "collector_role_mismatch"
)

// PublicationStrandedReasons is the closed set of derived reasons.
var PublicationStrandedReasons = []string{"collector_revoked", "collector_not_reporting", "collector_identity_unreported", "collector_identity_mismatch", StrandedNoCollectorHolder, StrandedCollectorNotHolder, StrandedCollectorRoleMismatch}

// PublicationCollectorReportStale is how old a collector's last collection
// request may be before its due tombstones count as not reporting. A node
// asks for collection only when no export is pending, and one export run is
// bounded at 30 minutes.
const PublicationCollectorReportStale = time.Hour

// publicationCollectorReportRefresh bounds report writes per node.
const publicationCollectorReportRefresh = time.Minute

// tombstoneStrandedReportSQL is evaluated over a tombstone t, its publication
// p, the collector node cn and the collector's report cr (LEFT JOINed). It is
// the WHEN arms of a CASE: the report reasons.
const tombstoneStrandedReportSQL = `
 WHEN t.revoked_at IS NOT NULL OR t.collected_at IS NOT NULL OR t.grace_until>clock_timestamp() THEN NULL
 WHEN cn.revoked_at IS NOT NULL THEN 'collector_revoked'
 WHEN cr.node_id IS NULL OR cr.reported_at<clock_timestamp()-$STALE*interval '1 second' THEN 'collector_not_reporting'
 WHEN cr.backend_id IS NULL AND t.collector_node_id<>t.node_id THEN 'collector_identity_unreported'
 WHEN cr.backend_id IS NOT NULL AND (cr.backend_id<>p.backend_id OR cr.backend_config_sha256<>p.backend_config_sha256 OR cr.backend_scope<>p.backend_scope) THEN 'collector_identity_mismatch'`

const tombstoneStrandedJoinSQL = ` JOIN snapshot_publications p ON p.id=t.publication_id JOIN nodes cn ON cn.id=t.collector_node_id LEFT JOIN snapshot_publication_collector_reports cr ON cr.node_id=t.collector_node_id`

// tombstoneStrandedReason is the expression under "off": the report reasons
// with the staleness bound inlined.
var tombstoneStrandedReason = strings.ReplaceAll(`CASE`+tombstoneStrandedReportSQL+`
 END`, "$STALE", strconv.FormatInt(int64(PublicationCollectorReportStale/time.Second), 10))

// tombstoneStrandedReasonEnforced is the expression under "enforce": the
// report reasons, then no_collector_holder, collector_not_holder and
// collector_role_mismatch (design §3.2). A collector that reports no identity
// records no role, so its tombstones show collector_role_mismatch (design §6).
var tombstoneStrandedReasonEnforced = strings.ReplaceAll(`CASE`+tombstoneStrandedReportSQL+collectorHolderWhensSQL("t.collector_node_id", "t.project_id")+`
 END`, "$STALE", strconv.FormatInt(int64(PublicationCollectorReportStale/time.Second), 10))

// strandedReasonSQL is the stranded reason expression of the configured
// collector holder mode.
func (s *Store) strandedReasonSQL() string {
	if s.collectorHoldersEnforce {
		return tombstoneStrandedReasonEnforced
	}
	return tombstoneStrandedReason
}

// recordCollectorReport stores the identity an authenticated collector
// reported, and the credential role its own backend file names (empty: none,
// as every REV_S3 node). A role is recorded only with an identity. It writes
// only when the identity, role or reported key ID digest changed or the last write is older than
// publicationCollectorReportRefresh. The role is evidence and grants nothing.
func recordCollectorReport(ctx context.Context, tx *sql.Tx, node string, reported *PublicationBackend, credentialRole, accessKeyIDSHA256 string) error {
	var id, config, scope, role any
	if reported != nil {
		if !reported.valid() {
			// Invalid values never reach SQL; record "reported none".
			reported = nil
		} else {
			id, config, scope = reported.ID, reported.ConfigSHA256, reported.Scope
			if ValidPublicationCredentialRole(credentialRole) {
				role = credentialRole
			}
		}
	}
	_, e := tx.ExecContext(ctx, `INSERT INTO snapshot_publication_collector_reports AS r(node_id,backend_id,backend_config_sha256,backend_scope,credential_role,access_key_id_sha256,reported_at) VALUES($1,$2,$3,$4,$6,NULLIF($7,''),clock_timestamp())
 ON CONFLICT(node_id) DO UPDATE SET backend_id=EXCLUDED.backend_id,backend_config_sha256=EXCLUDED.backend_config_sha256,backend_scope=EXCLUDED.backend_scope,credential_role=EXCLUDED.credential_role,access_key_id_sha256=EXCLUDED.access_key_id_sha256,reported_at=EXCLUDED.reported_at
 WHERE r.backend_id IS DISTINCT FROM EXCLUDED.backend_id OR r.backend_config_sha256 IS DISTINCT FROM EXCLUDED.backend_config_sha256 OR r.backend_scope IS DISTINCT FROM EXCLUDED.backend_scope OR r.credential_role IS DISTINCT FROM EXCLUDED.credential_role OR r.access_key_id_sha256 IS DISTINCT FROM EXCLUDED.access_key_id_sha256 OR r.reported_at<EXCLUDED.reported_at-$5*interval '1 second'`, node, id, config, scope, int64(publicationCollectorReportRefresh/time.Second), role, accessKeyIDSHA256)
	return e
}
