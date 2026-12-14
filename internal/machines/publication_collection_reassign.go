package machines

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// Source dispositions an administrator may assert when moving collection off
// the current collector. source_revoked is checked against node state;
// source_declared_lost is an explicit, recorded administrator declaration for a
// node that is gone but not (yet) revoked.
const (
	CollectionSourceRevoked      = "source_revoked"
	CollectionSourceDeclaredLost = "source_declared_lost"
)

// PublicationCollectionAssignment is the durable record of one reassignment.
type PublicationCollectionAssignment struct {
	OperationID          string    `json:"operation_id"`
	TombstoneOperationID string    `json:"tombstone_operation_id"`
	PublicationID        string    `json:"publication_id"`
	ProjectID            string    `json:"project_id"`
	FromNodeID           string    `json:"from_node_id"`
	ToNodeID             string    `json:"to_node_id"`
	Disposition          string    `json:"disposition"`
	CollectionStarted    bool      `json:"collection_started"`
	RequestedBy          string    `json:"requested_by"`
	AssignedAt           time.Time `json:"assigned_at"`
}

const assignmentColumns = `operation_id,tombstone_operation_id,publication_id,project_id,from_node_id,to_node_id,disposition,collection_started,requested_by,assigned_at`

func scanAssignment(row scanner) (PublicationCollectionAssignment, error) {
	var a PublicationCollectionAssignment
	e := row.Scan(&a.OperationID, &a.TombstoneOperationID, &a.PublicationID, &a.ProjectID, &a.FromNodeID, &a.ToNodeID, &a.Disposition, &a.CollectionStarted, &a.RequestedBy, &a.AssignedAt)
	return a, e
}

// ReassignPublicationCollection moves a live tombstone's collection to another
// node. It requires a platform administrator with write membership of the
// project, and is allowed only when:
//
//   - the tombstone is live and not yet collected;
//   - the current collector is revoked (source_revoked), or the administrator
//     explicitly declares it lost (source_declared_lost);
//   - a started collection's lease has expired, so the previous collector's
//     bounded run has ended; the previous collector can no longer fetch or
//     complete this collection once the assignment commits;
//   - the target node is enrolled, not revoked, in the project's pool and not
//     the current collector;
//   - this control plane is configured for the publication's destination
//     identity. The target node must also report that identity when it asks
//     for work, or it receives none.
//
// Under publication_collector_holders "enforce" (SNP-06/SNP-13 S3) the target
// must also be an eligible collector (design §3.1): a live collector holder
// row for the publication's identity, and a fresh collection request that
// reported that identity and credential_role collector. Otherwise the move is
// refused with a typed PublicationHolderRefusal (409): no_collector_holder
// when no node of the pool holds one, target_not_collector_holder, or
// target_role_mismatch. source_declared_lost stays allowed, toward an
// eligible target only. Nothing falls back to a node that is not a holder.
//
// Reference fences, plan pinning and exactly-once remote-charge release are
// unchanged: they run when the new collector asks for and completes the work.
// Exactly one collector is assigned at any time.
func (s *Store) ReassignPublicationCollection(ctx context.Context, actor, project, publication, key, toNode, disposition string, backend PublicationBackend) (_ PublicationCollectionAssignment, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	var empty PublicationCollectionAssignment
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(publication) || !text(key, 256) || !text(toNode, 128) || (disposition != CollectionSourceRevoked && disposition != CollectionSourceDeclaredLost) {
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
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	// An unknown publication, or one of another project, is refused 403
	// exactly like a non-member (SEC-57, as SEC-56 for delete-revoke), before
	// the idempotency lookup and the quota locks, so its answer cannot depend
	// on this project's quota rows, keys or tombstone state. A publication of
	// this project without a live tombstone is a state conflict (409) below.
	if e = publicationInProject(ctx, tx, project, publication); e != nil {
		return empty, false, e
	}
	old, raw, h, e := publicationRequest(ctx, tx, project, "snapshot.publication.collection.reassign", key, map[string]string{"publication_id": publication, "to_node_id": toNode, "disposition": disposition})
	if e != nil {
		return empty, false, e
	}
	if old != "" {
		a, e := scanAssignment(tx.QueryRowContext(ctx, `SELECT `+assignmentColumns+` FROM snapshot_publication_collection_assignments WHERE operation_id=$1 AND project_id=$2`, old, project))
		if e != nil {
			return empty, false, e
		}
		return confirmedRelease(a, true, tx.Commit())
	}
	if e = lockPublicationProject(ctx, tx, project); e != nil {
		return empty, false, e
	}
	var current string
	if e = tx.QueryRowContext(ctx, `SELECT collector_node_id FROM snapshot_publication_tombstones WHERE publication_id=$1 AND project_id=$2 AND revoked_at IS NULL`, publication, project).Scan(&current); errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrConflict
	} else if e != nil {
		return empty, false, e
	}
	if current == toNode {
		return empty, false, ErrConflict
	}
	// Node rows next, in id order, matching the node-identity step of the
	// collector's project -> node -> publication -> tombstone lock order.
	first, second := current, toNode
	if second < first {
		first, second = second, first
	}
	type nodeState struct {
		revoked bool
		pool    string
	}
	nodes := map[string]nodeState{}
	for _, id := range []string{first, second} {
		var n nodeState
		e = tx.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL OR state='Revoked',pool FROM nodes WHERE id=$1 FOR SHARE`, id).Scan(&n.revoked, &n.pool)
		if errors.Is(e, sql.ErrNoRows) {
			return empty, false, ErrConflict
		}
		if e != nil {
			return empty, false, e
		}
		nodes[id] = n
	}
	if disposition == CollectionSourceRevoked && !nodes[current].revoked {
		return empty, false, ErrConflict
	}
	var pool string
	if e = tx.QueryRowContext(ctx, `SELECT pool FROM project_quotas WHERE project_id=$1`, project).Scan(&pool); e != nil {
		return empty, false, e
	}
	var certified bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM node_certificates WHERE node_id=$1)`, toNode).Scan(&certified); e != nil {
		return empty, false, e
	}
	if target := nodes[toNode]; target.revoked || target.pool != pool || !certified {
		return empty, false, ErrConflict
	}
	p, e := scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE id=$1 AND project_id=$2 FOR UPDATE`, publication, project))
	if e != nil {
		return empty, false, e
	}
	if !backend.Enabled || !backend.valid() || backend.ID != p.Backend.ID || backend.ConfigSHA256 != p.Backend.ConfigSHA256 || backend.Scope != p.Backend.Scope {
		return empty, false, ErrConflict
	}
	if s.collectorHoldersEnforce {
		if e = eligibleReassignTarget(ctx, tx, toNode, project, p); e != nil {
			return empty, false, e
		}
	}
	t, e := scanTombstone(tx.QueryRowContext(ctx, `SELECT `+tombstoneColumns+` FROM snapshot_publication_tombstones WHERE publication_id=$1 AND project_id=$2 AND revoked_at IS NULL FOR UPDATE`, publication, project))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrConflict
	}
	if e != nil {
		return empty, false, e
	}
	if t.CollectorNodeID != current || t.CollectedAt != nil {
		return empty, false, ErrConflict
	}
	// A reboot-fenced source machine's publication stays with its collector
	// and deferred; reassignment would hand retained-graph holds to new work.
	if fenced, e := publicationRebootFenced(ctx, tx, publication); e != nil {
		return empty, false, e
	} else if fenced {
		return empty, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	started := t.CollectionStartedAt != nil
	if started && (t.CollectionLease == nil || t.CollectionLease.After(now)) {
		// The previous collector may still be running its bounded plan.
		return empty, false, ErrConflict
	}
	op, e := id()
	if e != nil {
		return empty, false, e
	}
	a := PublicationCollectionAssignment{OperationID: op, TombstoneOperationID: t.OperationID, PublicationID: publication, ProjectID: project, FromNodeID: current, ToNodeID: toNode, Disposition: disposition, CollectionStarted: started, RequestedBy: actor, AssignedAt: now}
	if e = syncOperation(ctx, tx, op, project, "snapshot.publication.collection.reassign", key, h, raw, map[string]string{"operation_id": op, "publication_id": publication, "to_node_id": toNode}, a); e != nil {
		return empty, false, e
	}
	// The lease stays expired (now) until the new collector's first hand-out;
	// the new collector is eligible at once.
	lease := any(nil)
	if started {
		lease = now
	}
	if _, e = tx.ExecContext(ctx, `UPDATE snapshot_publication_tombstones SET collector_node_id=$2,collection_lease_until=$3,next_check_at=GREATEST(tombstoned_at,LEAST(next_check_at,$4)),deferred_reason=NULL WHERE operation_id=$1`, t.OperationID, toNode, lease, now); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO snapshot_publication_collection_assignments(`+assignmentColumns+`) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, a.OperationID, a.TombstoneOperationID, a.PublicationID, a.ProjectID, a.FromNodeID, a.ToNodeID, a.Disposition, a.CollectionStarted, a.RequestedBy, a.AssignedAt); e != nil {
		return empty, false, e
	}
	return confirmedRelease(a, false, audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "publication.collection.reassign", audit.OutcomeSucceeded).Target(project, publication).Operation(op).Reason(disposition).With("tombstone_operation_id", t.OperationID, "from_node_id", current, "to_node_id", toNode, "collection_started", started)))
}

// Reassignment refusals under "enforce" (S3).
const (
	HolderRefusalNoCollectorHolder = "no_collector_holder"
	HolderRefusalTargetNotHolder   = "target_not_collector_holder"
	HolderRefusalTargetRole        = "target_role_mismatch"
)

// eligibleReassignTarget checks that toNode is an eligible collector of p
// (design §3.1). The node rows are already locked FOR SHARE; the target's
// holder row is taken FOR SHARE, so a withdrawal serializes with the move.
func eligibleReassignTarget(ctx context.Context, tx *sql.Tx, toNode, project string, p SnapshotPublication) error {
	holder, e := lockCollectorHolder(ctx, tx, toNode, project, p.Backend)
	if e != nil {
		return e
	}
	if !holder {
		var pooled bool
		if e = tx.QueryRowContext(ctx, `SELECT `+collectorHolderSQL("", "$2")+` FROM snapshot_publications p WHERE p.id=$1`, p.ID, project).Scan(&pooled); e != nil {
			return e
		}
		if !pooled {
			return holderRefusal(HolderRefusalNoCollectorHolder)
		}
		return holderRefusal(HolderRefusalTargetNotHolder)
	}
	reported, e := collectorReported(ctx, tx, toNode, p.Backend)
	if e != nil {
		return e
	}
	if !reported {
		return holderRefusal(HolderRefusalTargetRole)
	}
	return nil
}

// collectorReportSQL is true when the last collection request of node (an
// SQL expression) is fresh and reported identity $2,$3,$4 with
// credential_role collector (eligibility condition 2); $5 is the staleness
// bound in seconds.
func collectorReportSQL(node string) string {
	return `EXISTS(SELECT 1 FROM snapshot_publication_collector_reports cr WHERE cr.node_id=` + node + ` AND cr.backend_id=$2 AND cr.backend_config_sha256=$3 AND cr.backend_scope=$4 AND cr.credential_role='collector' AND cr.reported_at>=clock_timestamp()-$5*interval '1 second')`
}

// collectorReported checks eligibility condition 2 for node and backend.
func collectorReported(ctx context.Context, tx *sql.Tx, node string, backend PublicationBackend) (bool, error) {
	var reported bool
	e := tx.QueryRowContext(ctx, `SELECT `+collectorReportSQL("$1"), node, backend.ID, backend.ConfigSHA256, backend.Scope, int64(PublicationCollectorReportStale/time.Second)).Scan(&reported)
	return reported, e
}

// CollectionSourceNotCollector is the disposition of an initial pick (S4).
const CollectionSourceNotCollector = "source_not_collector"

// initialCollector picks a new tombstone's collector under "enforce" (S4,
// design §3.2). The source node stays the collector if it is eligible.
// Otherwise the pick is the eligible node of the project's pool with the
// fewest live, uncollected tombstones, ties by node ID, its holder row taken
// FOR SHARE so a withdrawal serializes with the pick. With no eligible node
// the source stays the collector and the tombstone strands once due. Callers
// hold the project quota locks and the publication row, which every
// tombstone, collection and reassignment takes before any holder row.
//
// The node rows of the source and of every live collector holder of the
// identity are taken FOR KEY SHARE first, in node ID order. Node revocation
// and grant lock the node row before its holder rows, and the tombstone and
// assignment inserts need FOR KEY SHARE on the nodes they name; taking a
// holder row first would deadlock with a concurrent revocation of that node.
func initialCollector(ctx context.Context, tx *sql.Tx, p SnapshotPublication, project string) (string, error) {
	if _, e := tx.ExecContext(ctx, `SELECT n.id FROM nodes n WHERE n.id=$1 OR n.id IN (SELECT h.node_id FROM snapshot_publication_credential_holders h WHERE h.backend_id=$2 AND h.backend_config_sha256=$3 AND h.backend_scope=$4 AND h.role='collector' AND h.revoked_at IS NULL) ORDER BY n.id FOR KEY SHARE OF n`, p.NodeID, p.Backend.ID, p.Backend.ConfigSHA256, p.Backend.Scope); e != nil {
		return "", e
	}
	source, e := lockCollectorHolder(ctx, tx, p.NodeID, project, p.Backend)
	if e != nil {
		return "", e
	}
	if source {
		if source, e = collectorReported(ctx, tx, p.NodeID, p.Backend); e != nil || source {
			return p.NodeID, e
		}
	}
	var pick string
	e = tx.QueryRowContext(ctx, `SELECT h.node_id FROM snapshot_publication_credential_holders h JOIN nodes hn ON hn.id=h.node_id JOIN project_quotas hq ON hq.project_id=$1 AND hq.pool=hn.pool
 WHERE h.backend_id=$2 AND h.backend_config_sha256=$3 AND h.backend_scope=$4 AND h.role='collector' AND h.revoked_at IS NULL AND h.node_id<>$6
 AND hn.revoked_at IS NULL AND hn.state<>'Revoked' AND EXISTS(SELECT 1 FROM node_certificates hc WHERE hc.node_id=hn.id) AND `+collectorReportSQL("h.node_id")+`
 ORDER BY (SELECT count(*) FROM snapshot_publication_tombstones x WHERE x.collector_node_id=h.node_id AND x.revoked_at IS NULL AND x.collected_at IS NULL),h.node_id LIMIT 1 FOR SHARE OF h`, project, p.Backend.ID, p.Backend.ConfigSHA256, p.Backend.Scope, int64(PublicationCollectorReportStale/time.Second), p.NodeID).Scan(&pick)
	if errors.Is(e, sql.ErrNoRows) {
		return p.NodeID, nil
	}
	return pick, e
}
