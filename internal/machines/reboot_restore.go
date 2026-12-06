package machines

import (
	"context"
	"database/sql"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// Owner-bound restore and import records (CKP-06 slice R1,
// docs/design/reboot-inventory-remaining-families.md §3.1 a). A restored or
// imported machine registers as an ordinary owner. Its graph restore binding
// must name the spec the helper derived from the owner's command, and the
// machine's restore reference row must name this machine, its restore
// operation and the command's snapshot or publication.
//
// Lock order: every writer that updates a restore reference row
// (ObserveRuntime, CompleteDelete, the import abort release) locks the
// restored machine FOR UPDATE first, and the 0084 fence trigger then locks it
// FOR SHARE. A writer that inserts one inserts its machine in the same
// transaction, which no registration can see. So validateRebootOwnership
// reads these rows after it locks the node's machines, in the operations
// loop, never before (the S1 snapshot and publication reads go before the
// machine locks; import aborts and restore references after).

// SnapshotRestoreSpec is the restore spec the helper derives from a version 3
// command (internal/localhelper RestoreSnapshot) and writes into the
// restored owner's restore.json.
func (c Command) SnapshotRestoreSpec() (hostruntime.SnapshotRestoreSpec, error) {
	if !c.Valid() || c.Version != 3 || c.RestoreIdentity == nil {
		return hostruntime.SnapshotRestoreSpec{}, ErrInvalid
	}
	spec := hostruntime.SnapshotRestoreSpec{SnapshotID: c.SnapshotID, ManifestSHA256: c.SnapshotManifestSHA256, ProjectID: c.RestoreProjectID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), NetworkMode: c.Template.EffectiveNetworkMode(), RuntimeProfile: c.Template.RuntimeProfile, Identity: *c.RestoreIdentity}
	if !spec.Valid() {
		return hostruntime.SnapshotRestoreSpec{}, ErrInvalid
	}
	return spec, nil
}

// rebootRestoreBound checks one owner's restore binding against its start
// command c and its machine's restore reference rows, read FOR SHARE. bound
// reports whether the graph binds a restore for this owner. An owner whose
// command is no restore must have neither a binding nor a reference row.
func rebootRestoreBound(ctx context.Context, tx *sql.Tx, node, machine string, c Command, b hostruntime.RecoveryRestoreBinding, bound bool) error {
	restored := c.Version == 3 || c.Version == 4
	if restored != bound {
		return ErrConflict
	}
	var snapshotRef, publicationRef struct {
		found                   bool
		operation, source, node string
	}
	e := tx.QueryRowContext(ctx, `SELECT operation_id,snapshot_id FROM snapshot_restore_references WHERE machine_id=$1 FOR SHARE`, machine).Scan(&snapshotRef.operation, &snapshotRef.source)
	if e == nil {
		snapshotRef.found = true
	} else if e != sql.ErrNoRows {
		return e
	}
	e = tx.QueryRowContext(ctx, `SELECT operation_id,publication_id,node_id FROM publication_restore_references WHERE machine_id=$1 FOR SHARE`, machine).Scan(&publicationRef.operation, &publicationRef.source, &publicationRef.node)
	if e == nil {
		publicationRef.found = true
	} else if e != sql.ErrNoRows {
		return e
	}
	if !restored {
		if snapshotRef.found || publicationRef.found {
			return ErrConflict
		}
		return nil
	}
	if b.OperationID != c.OperationID || b.CommandSHA256 != c.SHA256() || b.SnapshotID != c.SnapshotID || b.ManifestSHA256 != c.SnapshotManifestSHA256 {
		return ErrConflict
	}
	if c.Version == 3 {
		spec, e := c.SnapshotRestoreSpec()
		if e != nil || b.Import() || b.SpecSHA256 != spec.SHA256() {
			return ErrConflict
		}
		if !snapshotRef.found || publicationRef.found || snapshotRef.operation != c.OperationID || snapshotRef.source != c.SnapshotID {
			return ErrConflict
		}
		return nil
	}
	spec, e := c.PublicationRestoreSpec()
	if e != nil || !b.Import() || b.SpecSHA256 != spec.Restore.SHA256() || b.ImportSpecSHA256 != spec.SHA256() || b.PublicationID != spec.Source.PublicationID {
		return ErrConflict
	}
	if !publicationRef.found || snapshotRef.found || publicationRef.operation != c.OperationID || publicationRef.source != spec.Source.PublicationID || publicationRef.node != node {
		return ErrConflict
	}
	return nil
}
