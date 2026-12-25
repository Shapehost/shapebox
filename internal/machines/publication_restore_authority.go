package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func publicationRestoreAvailable(ctx context.Context, tx *sql.Tx, p SnapshotPublication) error {
	if p.State != "verified" && p.State != "released" {
		return ErrConflict
	}
	var available bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM snapshot_publication_reservations WHERE publication_id=$1 AND remote_released_at IS NULL) AND NOT EXISTS(SELECT 1 FROM snapshot_publication_cancellations WHERE publication_id=$1)`, p.ID).Scan(&available); e != nil {
		return e
	}
	if !available {
		return ErrConflict
	}
	return nil
}
func publicationRestoreIssuer(ctx context.Context, tx *sql.Tx, c Command) error {
	var actor, project string
	e := tx.QueryRowContext(ctx, `SELECT issuer_user_id,project_id FROM publication_restore_references WHERE operation_id=$1 AND machine_id=$2 AND node_id=$3 AND publication_id=$4`, c.OperationID, c.MachineID, c.NodeID, c.PublicationRestore.PublicationID).Scan(&actor, &project)
	if errors.Is(e, sql.ErrNoRows) {
		return ErrConflict
	}
	if e != nil {
		return e
	}
	if project != c.RestoreProjectID {
		return ErrConflict
	}
	return member(ctx, tx, actor, project, true)
}

// Called only after quota and authenticated target-node locks. It does not depend
// on the source node, its current generation, or a surviving local snapshot pair.
func publicationRestoreAuthority(ctx context.Context, tx *sql.Tx, c Command) error {
	if e := publicationFormatAdmission(c.PublicationRestore.PublicationFormat); e != nil {
		return e
	}
	var operationState string
	var revision int64
	if e := tx.QueryRowContext(ctx, `SELECT status,revision FROM operations WHERE id=$1 FOR SHARE`, c.OperationID).Scan(&operationState, &revision); e != nil {
		return e
	}
	if operationState != "pending" || revision != 0 {
		return ErrConflict
	}

	// The target staging hold pins the published disks during import.
	// Wait for any pending release and keep the live row locked through
	// grant commit, without acquiring a lock on the source node.
	var held bool
	if e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM publication_restore_references WHERE operation_id=$1 AND machine_id=$2 AND node_id=$3 AND project_id=$4 AND publication_id=$5 AND staging_mib=$6 AND released_at IS NULL FOR SHARE)`, c.OperationID, c.MachineID, c.NodeID, c.RestoreProjectID, c.PublicationRestore.PublicationID, PublicationStagingMiB).Scan(&held); e != nil {
		return e
	}
	if !held {
		return ErrConflict
	}
	p, e := scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE id=$1 AND project_id=$2 FOR SHARE`, c.PublicationRestore.PublicationID, c.RestoreProjectID))
	if e != nil {
		return e
	}
	if e = publicationRestoreAvailable(ctx, tx, p); e != nil {
		return e
	}
	source := c.PublicationRestore
	if !samePublicationFormat(p.PublicationFormat, source.PublicationFormat) || p.Source != source.SourceSpec() || p.Backend.ID != source.BackendID || p.Backend.ConfigSHA256 != source.BackendConfigSHA256 || p.Backend.Scope != source.BackendScope {
		return ErrConflict
	}
	export, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return e
	}
	completion, e := loadPublicationCompletion(ctx, tx, p, export, false)
	if e != nil {
		return e
	}
	if completion.Decision.ManifestSHA256 != source.PublicationManifestSHA256 {
		return ErrConflict
	}
	return nil
}
func (s *Store) AuthorizePublicationRestore(ctx context.Context, leaf *x509.Certificate, operation, hash, scope string, backend PublicationBackend) (executiongrant.Grant, error) {
	var z executiongrant.Grant
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) || (scope != executiongrant.PublicationRestoreBeginScope && scope != executiongrant.PublicationRestoreWriteScope && scope != executiongrant.PublicationRestoreSealScope) {
		return z, ErrInvalid
	}
	if s.signer == nil {
		return z, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return z, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return z, e
	}
	c, e := loadCommand(ctx, tx, node, operation)
	if e != nil {
		return z, e
	}
	if c.Version != 4 || c.PublicationRestore == nil || c.SHA256() != hash {
		return z, ErrConflict
	}
	if e = deliveryAuthority(ctx, tx, leaf, c); e != nil {
		return z, e
	}
	if e = publicationRestoreAbortAbsent(ctx, tx, c); e != nil {
		return z, e
	}
	source := c.PublicationRestore
	if !backend.Enabled || !backend.valid() || backend.ID != source.BackendID || backend.ConfigSHA256 != source.BackendConfigSHA256 || backend.Scope != source.BackendScope {
		return z, ErrNoCapacity
	}
	var received bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_command_receipts WHERE operation_id=$1 AND assignment_id=$2 AND node_id=$3 AND command_sha256=$4)`, operation, c.AssignmentID, node, hash).Scan(&received); e != nil {
		return z, e
	}
	if !received {
		return z, ErrConflict
	}
	if e := rebootUnfenced(ctx, tx, c.MachineID); e != nil {
		return z, e
	}
	// The target row lock cannot stop certificate overlap, heartbeat or
	// qualification expiry while waiting for staging and machine locks.
	if e = authenticate(ctx, tx, leaf, c.NodeID); e != nil {
		return z, e
	}
	if e = snapshotNodeReady(ctx, tx, c); e != nil {
		return z, e
	}
	grant, e := s.signer.SignPublicationRestore(scope, hash, node, c.NodeGeneration, operation, time.Now().UTC())
	if e != nil {
		return z, e
	}
	return confirmedResult(grant, tx.Commit())
}
