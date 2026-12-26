package machines

import (
	"context"
	"database/sql"
	"errors"
)

// Private placement comparison for a historical compressed publication. Pins
// describe the proposed target, independently of the source worker. A distinct
// node ID does not establish a separate physical failure domain.
type publicationV2RestorePins struct {
	Target                                   publicationV2SourcePins
	ProjectID, PublicationID, ManifestSHA256 string
	Backend                                  PublicationBackend
}

// A single read-only snapshot, without placement locks or authority to import.
// Access and capacity must be rechecked under lock. Provider contents
// and actual decoder memory use require separate evidence.
func (s *Store) checkPublicationV2RestoreFit(ctx context.Context, actor string, pins publicationV2RestorePins) (err error) {
	defer unknownIsUnauthorized(&err)
	if !text(actor, 128) {
		return ErrInvalid
	}
	target := pins.Target
	if !text(pins.ProjectID, 128) || !commandID.MatchString(pins.PublicationID) || !commandHash.MatchString(pins.ManifestSHA256) ||
		!pins.Backend.Enabled || !pins.Backend.valid() || !text(target.NodeID, 128) || !target.Format.Valid() ||
		!commandHash.MatchString(target.GenerationSHA256) || !commandHash.MatchString(target.ExecutableSHA256) || !commandHash.MatchString(target.PolicySHA256) {
		return ErrNoCapacity
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = checkMember(ctx, tx, actor, pins.ProjectID, true, false); err != nil {
		return err
	}
	pub, err := scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE id=$1 AND project_id=$2`, pins.PublicationID, pins.ProjectID))
	if err != nil {
		return err
	}
	var quota Quota
	if err = tx.QueryRowContext(ctx, `SELECT machines,vcpus,memory_mib,disk_mib,pool FROM project_quotas WHERE project_id=$1`, pins.ProjectID).Scan(&quota.Machines, &quota.VCPUs, &quota.MemoryMiB, &quota.DiskMiB, &quota.Pool); err != nil {
		return err
	}
	if pub.NodeID == target.NodeID || !samePublicationFormat(pub.PublicationFormat, &target.Format) ||
		pub.Backend.ID != pins.Backend.ID || pub.Backend.ConfigSHA256 != pins.Backend.ConfigSHA256 || pub.Backend.Scope != pins.Backend.Scope {
		return ErrNoCapacity
	}
	if err = publicationRestoreAvailable(ctx, tx, pub); err != nil {
		return err
	}
	if err = publicationNotTombstoned(ctx, tx, pub.ID); err != nil {
		return err
	}
	export, err := loadPublicationCommand(ctx, tx, pub)
	if err != nil {
		return err
	}
	done, err := loadPublicationCompletion(ctx, tx, pub, export, false)
	if err != nil {
		return err
	}
	snap, err := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 AND project_id=$2`, pub.SnapshotID, pub.ProjectID))
	if err != nil {
		return err
	}
	if snap.Manifest == nil || snap.ManifestSHA256 != pub.SourceManifestSHA256 || done.Decision.ManifestSHA256 != pins.ManifestSHA256 || snap.Command.SourceNodeID != pub.NodeID {
		return ErrConflict
	}
	if _, err = verifiedRestoreSource(pub, snap.Manifest, done); err != nil {
		return err
	}
	template, err := scanTemplate(tx.QueryRowContext(ctx, `SELECT `+templateColumns+` FROM machine_templates WHERE id=$1`, snap.TemplateID))
	if err != nil {
		return err
	}
	spec := template.Spec
	if snap.Command.InitrdSHA256 == "" {
		return ErrSnapshotInitramfsRequired
	}
	// Equivalent effective shapes can have different command identities.
	// Preserve the distinction between omitted and explicit legacy profiles.
	if spec.ArtifactPolicyID != snap.Command.ArtifactPolicyID || spec.RuntimeProfileSHA256 != snap.Command.RuntimeProfileSHA256 {
		return ErrNoCapacity
	}
	if !spec.QualifiedRuntimeProfile() || spec.Pool != quota.Pool {
		return ErrNoCapacity
	}
	if _, err = publicationRestoreCandidates(ctx, tx, pins.ProjectID, quota, spec); err != nil {
		return err
	}
	if err = qualifiedRuntimeProfile(ctx, tx, target.NodeID, spec); err != nil {
		return err
	}
	if err = qualifiedNetwork(ctx, tx, target.NodeID, spec.NetworkMode); err != nil {
		return err
	}
	used, err := usage(ctx, tx, "node_id", target.NodeID)
	if err != nil {
		return err
	}
	// qualifiedRuntimeProfile checks the complete policy manifest and validates
	// the generation's resource envelope against the configured capacity.
	var c Capacity
	err = tx.QueryRowContext(ctx, `SELECT c.vcpus,c.memory_mib,c.disk_mib
 FROM nodes n JOIN node_inventory v ON v.id=n.id
 JOIN node_capacities c ON c.node_id=n.id JOIN node_qualifications q ON q.id=n.qualification_id
 WHERE n.id=$1 AND n.pool=$2 AND n.reported_generation=$3
 AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND q.valid_until>clock_timestamp()
 AND NOT c.maintenance AND NOT c.drain_only AND c.resource_policy_sha256=$4
 AND q.receipt->'host_generation'->>'helper_sha256'=$5
 AND q.receipt->'host_generation'->'resource_envelope'->>'node_executable_sha256'=$5
 AND q.receipt->'host_generation'->'artifacts'->>'initrd'=$6
 AND q.receipt->'host_generation'->'artifacts'->>'kernel'=$7
 AND q.receipt->'host_generation'->'artifacts'->>'rootfs'=$8
 AND q.receipt->'host_generation'->'artifacts'->>'data_disk'=$9
 AND NOT EXISTS(SELECT 1 FROM publication_restore_references WHERE node_id=n.id AND released_at IS NULL)`,
		target.NodeID, spec.Pool, target.GenerationSHA256, target.PolicySHA256, target.ExecutableSHA256,
		snap.Command.InitrdSHA256, snap.Command.KernelSHA256, snap.Command.RootFSSHA256, snap.Command.DataDiskSHA256).Scan(&c.VCPUs, &c.MemoryMiB, &c.DiskMiB)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if err != nil {
		return err
	}
	if spec.VCPUs > c.VCPUs-used.VCPUs || spec.MemoryMiB+spec.OverheadMiB > c.MemoryMiB-used.MemoryMiB ||
		spec.DiskMiB+spec.SnapshotMiB+PublicationStagingMiB > c.DiskMiB-used.DiskMiB {
		return ErrNoCapacity
	}
	return tx.Commit()
}
