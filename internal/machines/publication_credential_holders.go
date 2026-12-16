package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// Publication credential holders (SNP-06 / SNP-13 slices S1 to S3,
// docs/design/publication-credential-holders.md §3.1 and §3.2).
//
// A holder is a platform administrator's record that one node holds the
// bucket credential of one role for one destination identity. The record is
// the authority. The role a node reports from its own backend file is only a
// consistency check: it is shown next to the record and never grants
// anything.
//
// With publication_collector_holders "off" (the default) neither the record
// nor the report changes collector selection or reassignment. With
// "enforce" (S3), collection is handed out, kept (every page, progress and
// completion request) and reassigned only to an eligible collector, and
// never falls back to a node that is not one. A node N is an eligible
// collector of publication P when:
//
//  1. a live holder row records (N, P's identity, collector);
//  2. N's last collection request is fresh and reported P's identity and
//     credential_role collector (at hand-out, the request itself);
//  3. N is not revoked, holds a certificate and is in P's project pool.
//
// A due tombstone whose collector is not eligible is skipped without a write
// and shows a stranded reason. The initial collector (the source node) is
// unchanged in S3.

// Credential roles (design §3.1).
const (
	PublicationRolePublisher = "publisher"
	PublicationRoleCollector = "collector"
)

// Collector holder modes (publication_collector_holders, design §3.2). The
// mode is trusted control-plane configuration, never tenant input.
const (
	PublicationCollectorHoldersOff     = "off"
	PublicationCollectorHoldersEnforce = "enforce"
)

// SetPublicationCollectorHolders configures the collector holder mode. The
// empty mode selects "off". Anything else is refused.
func (s *Store) SetPublicationCollectorHolders(mode string) error {
	switch mode {
	case "", PublicationCollectorHoldersOff:
		s.collectorHoldersEnforce = false
	case PublicationCollectorHoldersEnforce:
		s.collectorHoldersEnforce = true
	default:
		return ErrInvalid
	}
	return nil
}

// errCollectorNotHolder refuses a page, progress report or completion of a
// started, uncollected collection under "enforce" when the collector no
// longer holds a live collector holder row (a withdrawal mid-run). The node
// stops with its progress recorded and the tombstone and remote charge kept.
var errCollectorNotHolder = errors.Join(ErrConflict, errors.New("publication collector is not a collector holder"))

// collectorHolderSQL is true when a live collector holder row for the
// identity of publication p (an alias in the enclosing query) records node
// (an SQL expression; "" for any node), on a node that is not revoked, has a
// certificate and is in the pool of project (an SQL expression): eligibility
// conditions 1 and 3.
func collectorHolderSQL(node, project string) string {
	onNode := ""
	if node != "" {
		onNode = ` AND h.node_id=` + node
	}
	return `EXISTS(SELECT 1 FROM snapshot_publication_credential_holders h JOIN nodes hn ON hn.id=h.node_id JOIN project_quotas hq ON hq.project_id=` + project + ` AND hq.pool=hn.pool
 WHERE h.backend_id=p.backend_id AND h.backend_config_sha256=p.backend_config_sha256 AND h.backend_scope=p.backend_scope AND h.role='collector' AND h.revoked_at IS NULL` + onNode + `
 AND hn.revoked_at IS NULL AND hn.state<>'Revoked' AND EXISTS(SELECT 1 FROM node_certificates hc WHERE hc.node_id=hn.id))`
}

// collectorHolderWhensSQL are the holder stranded reasons, in precedence
// order, for the collector expression node of a tombstone of project, with
// its report cr. They follow the report reasons.
func collectorHolderWhensSQL(node, project string) string {
	return `
 WHEN NOT ` + collectorHolderSQL("", project) + ` THEN '` + StrandedNoCollectorHolder + `'
 WHEN NOT ` + collectorHolderSQL(node, project) + ` THEN '` + StrandedCollectorNotHolder + `'
 WHEN cr.credential_role IS DISTINCT FROM 'collector' THEN '` + StrandedCollectorRoleMismatch + `'`
}

// lockCollectorHolder takes the collector's live holder row for backend FOR
// SHARE if the node is eligible under conditions 1 and 3, so a withdrawal
// (which locks the row FOR UPDATE) serializes with the request. Callers hold
// the node identity lock first, as grant and node revocation take the node
// row before holder rows.
func lockCollectorHolder(ctx context.Context, tx *sql.Tx, node, project string, backend PublicationBackend) (bool, error) {
	var holder string
	e := tx.QueryRowContext(ctx, `SELECT h.id FROM snapshot_publication_credential_holders h JOIN nodes hn ON hn.id=h.node_id JOIN project_quotas hq ON hq.project_id=$2 AND hq.pool=hn.pool
 WHERE h.node_id=$1 AND h.backend_id=$3 AND h.backend_config_sha256=$4 AND h.backend_scope=$5 AND h.role='collector' AND h.revoked_at IS NULL
 AND hn.revoked_at IS NULL AND hn.state<>'Revoked' AND EXISTS(SELECT 1 FROM node_certificates hc WHERE hc.node_id=hn.id) FOR SHARE OF h`, node, project, backend.ID, backend.ConfigSHA256, backend.Scope).Scan(&holder)
	if errors.Is(e, sql.ErrNoRows) {
		return false, nil
	}
	return e == nil, e
}

// ValidPublicationCredentialRole reports whether role is a named credential
// role. The empty role (a node that names none) is not one.
func ValidPublicationCredentialRole(role string) bool {
	return role == PublicationRolePublisher || role == PublicationRoleCollector
}

// Holder report statuses, derived for a live holder from the node's last
// collection request. Only "consistent" means the node's own backend file
// agrees with the record; every other value is a configuration mismatch to
// fix before credentials are narrowed. None of them grants or refuses work.
const (
	HolderReportConsistent         = "consistent"
	HolderReportNodeRevoked        = "node_revoked"
	HolderReportNotReporting       = "not_reporting"
	HolderReportIdentityUnreported = "identity_unreported"
	HolderReportIdentityMismatch   = "identity_mismatch"
	HolderReportRoleUnreported     = "role_unreported"
	HolderReportRoleMismatch       = "role_mismatch"
)

// PublicationHolderReportStatuses is the closed set, in precedence order.
var PublicationHolderReportStatuses = []string{HolderReportNodeRevoked, HolderReportNotReporting, HolderReportIdentityUnreported, HolderReportIdentityMismatch, HolderReportRoleUnreported, HolderReportRoleMismatch, HolderReportConsistent}

// PublicationHolderListLimit bounds one holder listing.
const PublicationHolderListLimit = 500

// PublicationCredentialHolder is one holder row with the node's state and
// last report. Report fields are evidence only.
type PublicationCredentialHolder struct {
	ID        string             `json:"id"`
	NodeID    string             `json:"node_id"`
	Backend   PublicationBackend `json:"backend"`
	Role      string             `json:"role"`
	GrantedBy string             `json:"granted_by"`
	GrantedAt time.Time          `json:"granted_at"`
	RevokedBy string             `json:"revoked_by,omitempty"`
	RevokedAt *time.Time         `json:"revoked_at,omitempty"`
	RotatedBy string             `json:"rotated_by,omitempty"`
	RotatedAt *time.Time         `json:"rotated_at,omitempty"`

	NodeRevoked bool `json:"node_revoked"`
	// RotationDue marks a row of a revoked node whose bucket credential has
	// not been recorded as rotated (S5, design §3.3): revoking a node does
	// not revoke its credential at the provider. Withdrawn rows count too.
	// Report only: it blocks nothing (Q3).
	RotationDue     bool                `json:"rotation_due"`
	ReportedBackend *PublicationBackend `json:"reported_backend,omitempty"`
	ReportedRole    string              `json:"reported_role,omitempty"`
	ReportedAt      *time.Time          `json:"reported_at,omitempty"`
	// The latest node report, scoped to ReportedBackend. It is not proof
	// of which key was in use when this holder record was granted.
	ReportedAccessKeyIDSHA256 string `json:"reported_access_key_id_sha256,omitempty"`
	// ReportStatus is set for live rows only (PublicationHolderReportStatuses).
	ReportStatus string `json:"report_status,omitempty"`
}

// PublicationHolderList is one bounded listing: live rows first, then
// withdrawn ones, newest grant first.
type PublicationHolderList struct {
	Holders   []PublicationCredentialHolder `json:"holders"`
	Truncated bool                          `json:"truncated"`
	Next      string                        `json:"next,omitempty"`
}

// PublicationHolderRefusal is a typed refusal of a holder command. It is a
// conflict (409) with a reason.
type PublicationHolderRefusal struct{ Reason string }

func (r *PublicationHolderRefusal) Error() string {
	return "publication credential holder: " + r.Reason
}
func (r *PublicationHolderRefusal) Unwrap() error { return ErrConflict }

// Holder refusal reasons.
const (
	HolderRefusalNodeUnknown        = "node_unknown"
	HolderRefusalNodeRevoked        = "node_revoked"
	HolderRefusalRoleConflict       = "holder_role_conflict"
	HolderRefusalNotFound           = "holder_not_found"
	HolderRefusalBackendUnavailable = "publication_backend_unconfigured"
	HolderRefusalNodeNotRevoked     = "node_not_revoked"
)

func holderRefusal(reason string) error { return &PublicationHolderRefusal{Reason: reason} }

// holderReportStatus derives the report status of a live holder. A report
// older than PublicationCollectorReportStale counts as not reporting, as for
// stranded tombstones.
func holderReportStatus(h PublicationCredentialHolder, now time.Time) string {
	switch {
	case h.NodeRevoked:
		return HolderReportNodeRevoked
	case h.ReportedAt == nil || now.Sub(*h.ReportedAt) > PublicationCollectorReportStale:
		return HolderReportNotReporting
	case h.ReportedBackend == nil:
		return HolderReportIdentityUnreported
	case !samePublicationIdentity(*h.ReportedBackend, h.Backend):
		return HolderReportIdentityMismatch
	case h.ReportedRole == "":
		return HolderReportRoleUnreported
	case h.ReportedRole != h.Role:
		return HolderReportRoleMismatch
	}
	return HolderReportConsistent
}

func samePublicationIdentity(a, b PublicationBackend) bool {
	return a.ID == b.ID && a.ConfigSHA256 == b.ConfigSHA256 && a.Scope == b.Scope
}

const holderColumns = `h.id,h.node_id,h.backend_id,h.backend_config_sha256,h.backend_scope,h.role,h.granted_by,h.granted_at,h.revoked_by,h.revoked_at,h.rotated_by,h.rotated_at,
 n.revoked_at IS NOT NULL OR n.state='Revoked',cr.backend_id,cr.backend_config_sha256,cr.backend_scope,cr.credential_role,cr.reported_at,cr.access_key_id_sha256`

const holderJoins = ` FROM snapshot_publication_credential_holders h JOIN nodes n ON n.id=h.node_id LEFT JOIN snapshot_publication_collector_reports cr ON cr.node_id=h.node_id`

func scanHolder(row scanner, now time.Time) (PublicationCredentialHolder, error) {
	var h PublicationCredentialHolder
	var revokedBy, rotatedBy, reportedID, reportedConfig, reportedScope, reportedRole, reportedDigest sql.NullString
	var revokedAt, rotatedAt, reportedAt sql.NullTime
	if e := row.Scan(&h.ID, &h.NodeID, &h.Backend.ID, &h.Backend.ConfigSHA256, &h.Backend.Scope, &h.Role, &h.GrantedBy, &h.GrantedAt, &revokedBy, &revokedAt, &rotatedBy, &rotatedAt,
		&h.NodeRevoked, &reportedID, &reportedConfig, &reportedScope, &reportedRole, &reportedAt, &reportedDigest); e != nil {
		return h, e
	}
	h.GrantedAt = h.GrantedAt.UTC()
	h.RevokedBy, h.RotatedBy, h.ReportedRole = revokedBy.String, rotatedBy.String, reportedRole.String
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		h.RevokedAt = &t
	}
	if rotatedAt.Valid {
		t := rotatedAt.Time.UTC()
		h.RotatedAt = &t
	}
	if reportedAt.Valid {
		t := reportedAt.Time.UTC()
		h.ReportedAt = &t
	}
	if reportedID.Valid {
		h.ReportedAccessKeyIDSHA256 = reportedDigest.String
		h.ReportedBackend = &PublicationBackend{ID: reportedID.String, ConfigSHA256: reportedConfig.String, Scope: reportedScope.String}
	}
	if h.RevokedAt == nil {
		h.ReportStatus = holderReportStatus(h, now)
	}
	h.RotationDue = h.NodeRevoked && h.RotatedAt == nil
	return h, nil
}

func holderNow(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var now time.Time
	e := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now.UTC(), e
}

func holderEvent(actor, action string, h PublicationCredentialHolder) audit.Event {
	return audit.Admin(actor, action, audit.OutcomeSucceeded).Target("", h.ID).With("node_id", h.NodeID, "backend_id", h.Backend.ID, "backend_config_sha256", h.Backend.ConfigSHA256, "backend_scope", h.Backend.Scope, "role", h.Role)
}

// GrantPublicationCredentialHolder records that node holds the credential of
// role for the destination identity backend. Platform administrators only.
// A zero backend (none named, none configured) is refused after the
// administrator check.
// The node must be enrolled and not revoked. Granting the role a live row
// already records changes nothing and is reported as a replay; a live row of
// the other role is a conflict (withdraw it first). Each new row records
// publication.holder.grant in the same transaction.
func (s *Store) GrantPublicationCredentialHolder(ctx context.Context, actor, node string, backend PublicationBackend, role string) (_ PublicationCredentialHolder, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty PublicationCredentialHolder
	unconfigured := backend == PublicationBackend{}
	if !text(actor, 128) || !text(node, 128) || (!unconfigured && !backend.valid()) || !ValidPublicationCredentialRole(role) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return empty, false, e
	}
	if unconfigured {
		// No destination was named and this control plane has none.
		return empty, false, holderRefusal(HolderRefusalBackendUnavailable)
	}
	// The node row is locked as node revocation locks it, so a grant and a
	// revocation of the same node serialize and no live row survives a
	// revocation.
	var revoked bool
	if e = tx.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL OR state='Revoked' FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&revoked); errors.Is(e, sql.ErrNoRows) {
		return empty, false, holderRefusal(HolderRefusalNodeUnknown)
	} else if e != nil {
		return empty, false, e
	}
	if revoked {
		return empty, false, holderRefusal(HolderRefusalNodeRevoked)
	}
	now, e := holderNow(ctx, tx)
	if e != nil {
		return empty, false, e
	}
	existing, e := scanHolder(tx.QueryRowContext(ctx, `SELECT `+holderColumns+holderJoins+` WHERE h.node_id=$1 AND h.backend_id=$2 AND h.backend_config_sha256=$3 AND h.backend_scope=$4 AND h.revoked_at IS NULL FOR UPDATE OF h`, node, backend.ID, backend.ConfigSHA256, backend.Scope), now)
	if e == nil {
		if existing.Role != role {
			return empty, false, holderRefusal(HolderRefusalRoleConflict)
		}
		return confirmedRelease(existing, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	holder, e := id()
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_publication_credential_holders(id,node_id,backend_id,backend_config_sha256,backend_scope,role,granted_by,granted_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, holder, node, backend.ID, backend.ConfigSHA256, backend.Scope, role, actor, now); e != nil {
		return empty, false, e
	}
	h, e := scanHolder(tx.QueryRowContext(ctx, `SELECT `+holderColumns+holderJoins+` WHERE h.id=$1`, holder), now)
	if e != nil {
		return empty, false, e
	}
	return confirmedRelease(h, false, audit.RecordAndCommit(ctx, tx, holderEvent(actor, "publication.holder.grant", h)))
}

// RevokePublicationCredentialHolder withdraws one holder row. Platform
// administrators only. Withdrawing a withdrawn row changes nothing and is
// reported as a replay. Withdrawal records publication.holder.revoke. It does
// not touch the bucket credential, which stays valid at the provider until
// it is rotated (design §3.3, F9).
func (s *Store) RevokePublicationCredentialHolder(ctx context.Context, actor, holder string) (_ PublicationCredentialHolder, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty PublicationCredentialHolder
	if !text(actor, 128) || !commandID.MatchString(holder) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return empty, false, e
	}
	now, e := holderNow(ctx, tx)
	if e != nil {
		return empty, false, e
	}
	h, e := scanHolder(tx.QueryRowContext(ctx, `SELECT `+holderColumns+holderJoins+` WHERE h.id=$1 FOR UPDATE OF h`, holder), now)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, holderRefusal(HolderRefusalNotFound)
	}
	if e != nil {
		return empty, false, e
	}
	if h.RevokedAt != nil {
		return confirmedRelease(h, true, tx.Commit())
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_credential_holders SET revoked_by=$2,revoked_at=$3 WHERE id=$1 AND revoked_at IS NULL`, holder, actor, now); e != nil {
		return empty, false, e
	}
	h.RevokedBy, h.RevokedAt, h.ReportStatus = actor, &now, ""
	return confirmedRelease(h, false, audit.RecordAndCommit(ctx, tx, holderEvent(actor, "publication.holder.revoke", h)))
}

// MarkPublicationCredentialRotated records that the bucket credential behind
// one holder row of a revoked node has been rotated at the provider, which
// clears the row from the rotation report (S5, design §3.3). Platform
// administrators only. The node must be revoked: a row marked while its node
// is live would never show as due after a later revocation, so that is
// refused (node_not_revoked). Marking a marked row changes nothing and is
// reported as a replay. Each mark records publication.holder.rotated. It
// blocks and unblocks nothing (Q3).
func (s *Store) MarkPublicationCredentialRotated(ctx context.Context, actor, holder string) (_ PublicationCredentialHolder, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty PublicationCredentialHolder
	if !text(actor, 128) || !commandID.MatchString(holder) {
		return empty, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return empty, false, e
	}
	now, e := holderNow(ctx, tx)
	if e != nil {
		return empty, false, e
	}
	// A node's revocation is irreversible, so its state needs no lock.
	h, e := scanHolder(tx.QueryRowContext(ctx, `SELECT `+holderColumns+holderJoins+` WHERE h.id=$1 FOR UPDATE OF h`, holder), now)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, holderRefusal(HolderRefusalNotFound)
	}
	if e != nil {
		return empty, false, e
	}
	if h.RotatedAt != nil {
		return confirmedRelease(h, true, tx.Commit())
	}
	if !h.NodeRevoked {
		return empty, false, holderRefusal(HolderRefusalNodeNotRevoked)
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_credential_holders SET rotated_by=$2,rotated_at=$3 WHERE id=$1 AND rotated_at IS NULL`, holder, actor, now); e != nil {
		return empty, false, e
	}
	h.RotatedBy, h.RotatedAt, h.RotationDue = actor, &now, false
	return confirmedRelease(h, false, audit.RecordAndCommit(ctx, tx, holderEvent(actor, "publication.holder.rotated", h)))
}

// ListPublicationCredentialHolders lists holder rows, optionally of one node,
// with each node's state and last report. Platform administrators only.
func (s *Store) ListPublicationCredentialHolders(ctx context.Context, actor, node string) (PublicationHolderList, error) {
	return s.ListPublicationCredentialHoldersFiltered(ctx, actor, node, false)
}

// rotationDueSQL is true for a holder row h of node n that is rotation due.
const rotationDueSQL = `(n.revoked_at IS NOT NULL OR n.state='Revoked') AND h.rotated_at IS NULL`

// ListPublicationCredentialHoldersFiltered also filters to rotation-due rows
// (S5). The report is administrator-only: tenants never see other nodes'
// credential rows (coordinator decision, design §3.3).
func (s *Store) ListPublicationCredentialHoldersFiltered(ctx context.Context, actor, node string, rotationDue bool) (PublicationHolderList, error) {
	return s.PublicationCredentialHolderPage(ctx, actor, node, rotationDue, "")
}

// The checksum catches accidental filter changes and moved anchors.
// It conveys no authority. The caller must be an administrator on every page.
func holderPageCursor(h PublicationCredentialHolder, node string, rotationDue bool) string {
	binding := fmt.Sprintf("%s:%t:%t:%s", h.ID, h.RevokedAt != nil, rotationDue, node)
	return fmt.Sprintf("%s%x", h.ID, sha256.Sum256([]byte(binding)))
}

// PublicationCredentialHolderPage returns a live view. A sequence of pages
// is not one transaction. Restart the scan after concurrent holder changes.
func (s *Store) PublicationCredentialHolderPage(ctx context.Context, actor, node string, rotationDue bool, after string) (_ PublicationHolderList, err error) {
	defer unknownIsUnauthorized(&err)
	var empty PublicationHolderList
	if (after != "" && (len(after) != 96 || !commandID.MatchString(after[:32]))) || !text(actor, 128) || (node != "" && !text(node, 128)) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return empty, e
	}
	now, e := holderNow(ctx, tx)
	if e != nil {
		return empty, e
	}
	const filter = ` WHERE ($1='' OR h.node_id=$1) AND (NOT $2 OR (` + rotationDueSQL + `))`
	query := `SELECT ` + holderColumns + holderJoins + filter
	args := []any{node, rotationDue, PublicationHolderListLimit + 1}
	if after != "" {
		// Re-read the anchor and page in one snapshot. Grant time and ID are
		// immutable. Withdrawal can move a row to the other sort group.
		anchor, err := scanHolder(tx.QueryRowContext(ctx, query+` AND h.id=$3`, node, rotationDue, after[:32]), now)
		if errors.Is(err, sql.ErrNoRows) {
			return empty, ErrInvalid
		}
		if err != nil {
			return empty, err
		}
		if holderPageCursor(anchor, node, rotationDue) != after {
			return empty, ErrInvalid
		}
		query += ` AND ((h.revoked_at IS NOT NULL)>$4 OR
  ((h.revoked_at IS NOT NULL)=$4 AND
   (h.granted_at<$5 OR (h.granted_at=$5 AND h.id>$6))))`
		args = append(args, anchor.RevokedAt != nil, anchor.GrantedAt, anchor.ID)
	}
	rows, e := tx.QueryContext(ctx, query+` ORDER BY h.revoked_at IS NOT NULL,h.granted_at DESC,h.id LIMIT $3`, args...)
	if e != nil {
		return empty, e
	}
	defer rows.Close()
	out := PublicationHolderList{Holders: []PublicationCredentialHolder{}}
	for rows.Next() {
		h, e := scanHolder(rows, now)
		if e != nil {
			return empty, e
		}
		if len(out.Holders) == PublicationHolderListLimit {
			out.Truncated = true
			out.Next = holderPageCursor(out.Holders[len(out.Holders)-1], node, rotationDue)
			break
		}
		out.Holders = append(out.Holders, h)
	}
	if e = rows.Err(); e != nil {
		return empty, e
	}
	rows.Close()
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	return out, nil
}

// tombstoneHolderSQL derives, for tombstone t, the live holder role of its
// collector for the publication's identity, the role the collector last
// reported, and the number of live collector holders of that identity on
// non-revoked nodes of the project's pool. Evidence only (S1).
const tombstoneHolderSQL = `SELECT
 (SELECT h.role FROM snapshot_publication_credential_holders h WHERE h.node_id=t.collector_node_id AND h.backend_id=p.backend_id AND h.backend_config_sha256=p.backend_config_sha256 AND h.backend_scope=p.backend_scope AND h.revoked_at IS NULL),
 (SELECT cr.credential_role FROM snapshot_publication_collector_reports cr WHERE cr.node_id=t.collector_node_id),
 (SELECT count(*) FROM snapshot_publication_credential_holders h JOIN nodes n ON n.id=h.node_id JOIN project_quotas q ON q.project_id=t.project_id AND q.pool=n.pool
   WHERE h.backend_id=p.backend_id AND h.backend_config_sha256=p.backend_config_sha256 AND h.backend_scope=p.backend_scope AND h.role='collector' AND h.revoked_at IS NULL AND n.revoked_at IS NULL AND n.state<>'Revoked')
 FROM snapshot_publication_tombstones t JOIN snapshot_publications p ON p.id=t.publication_id WHERE t.operation_id=$1`

func tombstoneHolders(ctx context.Context, tx *sql.Tx, t *PublicationTombstone) error {
	var role, reported sql.NullString
	var holders int
	if e := tx.QueryRowContext(ctx, tombstoneHolderSQL, t.OperationID).Scan(&role, &reported, &holders); e != nil {
		return e
	}
	t.CollectorHolderRole, t.CollectorReportedRole, t.CollectorHolders = role.String, reported.String, &holders
	return nil
}
