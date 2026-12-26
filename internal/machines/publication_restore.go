package machines

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradeevents"
)

// RestorePublication admits a new machine from verified publication bytes. Source
// node availability and local snapshot lifetime are deliberately irrelevant.
//
// Target placement locks node rows with SKIP LOCKED, so admission never waits
// on a node row. A node skipped only because another transaction holds its
// row lock (a node RPC, a concurrent admission) is not proof of exhaustion:
// the attempt reports errPlacementContended and the whole transaction is
// retried within restorePlacementBudget, exactly like Create (SNP-19).
func (s *Store) RestorePublication(ctx context.Context, actor, project, publication, key string, backend PublicationBackend) (_ Machine, _ bool, err error) {
	defer unknownIsUnauthorized(&err)
	if !text(actor, 128) || !text(project, 128) || !commandID.MatchString(publication) || !text(key, 256) {
		return Machine{}, false, ErrInvalid
	}
	return retryContendedPlacement(ctx, restorePlacementBudget, func() (Machine, bool, error) {
		return s.restorePublicationOnce(ctx, actor, project, publication, key, backend)
	})
}

// restorePlacementBudget bounds whole-transaction retries of a contended
// publication restore placement (see createPlacementBudget).
var restorePlacementBudget = 5 * time.Second

// Both recovery and admission must bind the verified export to the captured
// disk pair, including its lengths and digests, even after local deletion.
func verifiedRestoreSource(p SnapshotPublication, manifest *hostruntime.SnapshotManifest, completion PublicationCompletion) (hostruntime.PublicationRestoreSource, error) {
	if manifest == nil {
		return hostruntime.PublicationRestoreSource{}, ErrConflict
	}
	source := hostruntime.PublicationRestoreSource{
		PublicationFormat:         clonePublicationFormat(p.PublicationFormat),
		PublicationID:             p.ID,
		PublicationManifestSHA256: completion.Decision.ManifestSHA256,
		BackendID:                 p.Backend.ID,
		BackendConfigSHA256:       p.Backend.ConfigSHA256,
		BackendScope:              p.Backend.Scope,
		Snapshot:                  *manifest,
	}
	if !source.Valid() || source.SourceSpec() != p.Source {
		return hostruntime.PublicationRestoreSource{}, ErrConflict
	}
	return source, nil
}

func (s *Store) restorePublicationOnce(ctx context.Context, actor, project, publication, key string, backend PublicationBackend) (Machine, bool, error) {
	var empty Machine
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, false, e
	}
	// An unknown publication, or one of another project, is refused like
	// an unknown id (403) before the idempotency record, so reusing a key
	// cannot turn the refusal into a changed-request 409 (SEC-58).
	// Publication rows are never deleted or moved, so a replay always
	// passes.
	if e = publicationInProject(ctx, tx, project, publication); e != nil {
		return empty, false, e
	}
	old, raw, h, e := publicationRequest(ctx, tx, project, "machine.restore.publication", key, map[string]string{"publication_id": publication, "backend_id": backend.ID, "backend_config_sha256": backend.ConfigSHA256, "backend_scope": backend.Scope})
	if e != nil {
		return empty, false, e
	}
	if old != "" {
		var encoded []byte
		if e = tx.QueryRowContext(ctx, `SELECT admission_result FROM machine_incarnations WHERE operation_id=$1`, old).Scan(&encoded); e != nil {
			return empty, false, e
		}
		if json.Unmarshal(encoded, &empty) != nil {
			return empty, false, ErrConflict
		}
		return confirmedAdmission(empty, true, tx.Commit())
	}
	var quota Quota
	if e = tx.QueryRowContext(ctx, `SELECT machines,vcpus,memory_mib,disk_mib,pool FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&quota.Machines, &quota.VCPUs, &quota.MemoryMiB, &quota.DiskMiB, &quota.Pool); e != nil {
		return empty, false, e
	}
	p, e := scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE id=$1 AND project_id=$2`, publication, project))
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrUnauthorized
	}
	if e != nil {
		return empty, false, e
	}
	if e = publicationFormatAdmission(p.PublicationFormat); e != nil {
		return empty, false, e
	}
	if !backend.Enabled || !backend.valid() || backend.ID != p.Backend.ID || backend.ConfigSHA256 != p.Backend.ConfigSHA256 || backend.Scope != p.Backend.Scope {
		return empty, false, ErrNoCapacity
	}
	if e = publicationRestoreAvailable(ctx, tx, p); e != nil {
		return empty, false, e
	}
	if e = publicationNotTombstoned(ctx, tx, p.ID); e != nil {
		return empty, false, e
	}
	r, e := scanSnapshot(tx.QueryRowContext(ctx, `SELECT `+snapshotColumns+` FROM disk_snapshots WHERE id=$1 AND project_id=$2`, p.SnapshotID, project))
	if e != nil {
		return empty, false, e
	}
	if r.Manifest == nil || r.ManifestSHA256 != p.SourceManifestSHA256 {
		return empty, false, ErrConflict
	}
	snapshot := r.ID
	template, e := scanTemplate(tx.QueryRowContext(ctx, `SELECT `+templateColumns+` FROM machine_templates WHERE id=$1 FOR SHARE`, r.TemplateID))
	if e != nil {
		return empty, false, e
	}
	spec := template.Spec
	if !spec.QualifiedRuntimeProfile() || spec.Pool != quota.Pool {
		return empty, false, ErrNoCapacity
	}
	// Restore requires a pinned immutable early-boot gate, never tenant rootfs code.
	var manifest []byte
	e = tx.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies WHERE id=$1 AND pool=$2 AND revoked_at IS NULL FOR SHARE`, spec.ArtifactPolicyID, spec.Pool).Scan(&manifest)
	if errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrNoCapacity
	}
	if e != nil {
		return empty, false, e
	}
	var a hostruntime.RuntimeArtifacts
	if json.Unmarshal(manifest, &a) != nil || !a.Valid() || a.Initrd != r.Command.InitrdSHA256 || a.Kernel != r.Command.KernelSHA256 || a.RootFS != r.Command.RootFSSHA256 || a.DataDisk != r.Command.DataDiskSHA256 || spec.ArtifactPolicyID != r.Command.ArtifactPolicyID {
		return empty, false, ErrNoCapacity
	}
	if a.Initrd == "" {
		return empty, false, ErrSnapshotInitramfsRequired
	}
	memory, disk := spec.MemoryMiB+spec.OverheadMiB, spec.DiskMiB+spec.SnapshotMiB
	candidates, e := publicationRestoreCandidates(ctx, tx, project, quota, spec)
	if e != nil {
		return empty, false, e
	}
	// fits evaluates one candidate. With locked=true it is authoritative: the
	// caller holds the node identity and capacity row locks. With locked=false
	// it is only a latest-committed hint used to decide whether a skipped node
	// is worth retrying for; it never admits.
	fits := func(candidate string, locked bool) (string, bool, error) {
		lock := ""
		if locked {
			lock = " FOR UPDATE"
		}
		var cap Capacity
		e := tx.QueryRowContext(ctx, `SELECT vcpus,memory_mib,disk_mib,maintenance FROM node_capacities WHERE node_id=$1`+lock, candidate).Scan(&cap.VCPUs, &cap.MemoryMiB, &cap.DiskMiB, &cap.Maintenance)
		if errors.Is(e, sql.ErrNoRows) || (e == nil && cap.Maintenance) {
			return "", false, nil
		}
		if e != nil {
			return "", false, e
		}
		// Fresh view evaluation occurs after both locks, including any lock wait.
		var generation string
		e = tx.QueryRowContext(ctx, `SELECT n.reported_generation FROM nodes n JOIN node_inventory v ON v.id=n.id JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1 AND n.pool=$2 AND v.state='Ready' AND v.readiness_scope='linux_microvm' AND q.receipt->'host_generation'->'artifacts'=$3::jsonb`, candidate, spec.Pool, string(manifest)).Scan(&generation)
		if errors.Is(e, sql.ErrNoRows) {
			return "", false, nil
		}
		if e != nil {
			return "", false, e
		}
		if e = qualifiedRuntimeProfile(ctx, tx, candidate, spec); errors.Is(e, ErrNoCapacity) {
			return "", false, nil
		} else if e != nil {
			return "", false, e
		}
		if e = qualifiedNetwork(ctx, tx, candidate, spec.NetworkMode); errors.Is(e, ErrNoCapacity) {
			return "", false, nil
		} else if e != nil {
			return "", false, e
		}
		u, e := usage(ctx, tx, "node_id", candidate)
		if e != nil {
			return "", false, e
		}
		if spec.VCPUs > cap.VCPUs-u.VCPUs || memory > cap.MemoryMiB-u.MemoryMiB || disk+PublicationStagingMiB > cap.DiskMiB-u.DiskMiB {
			return "", false, nil
		}
		var imports int
		if e = tx.QueryRowContext(ctx, `SELECT count(*) FROM publication_restore_references WHERE node_id=$1 AND released_at IS NULL`, candidate).Scan(&imports); e != nil {
			return "", false, e
		}
		if imports >= 1 {
			return "", false, nil
		}
		return generation, true, nil
	}
	var node, generation string
	var skipped []string
	for _, candidate := range candidates {
		var locked string
		e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE SKIP LOCKED`, candidate).Scan(&locked)
		if errors.Is(e, sql.ErrNoRows) {
			skipped = append(skipped, candidate)
			continue
		}
		if e != nil {
			return empty, false, e
		}
		g, ok, e := fits(candidate, true)
		if e != nil {
			return empty, false, e
		}
		if ok {
			node, generation = candidate, g
			break
		}
	}
	if node == "" {
		// A skipped node is not proof of exhaustion. Retry the whole
		// transaction (dropping all locks) while any skipped node could fit.
		for _, candidate := range skipped {
			_, ok, e := fits(candidate, false)
			if e != nil {
				return empty, false, e
			}
			if ok {
				return empty, false, errPlacementContended
			}
		}
		return empty, false, ErrNoCapacity
	}
	// Target locks precede publication locks. Admission never locks or queries
	// source node readiness, and source descriptor metadata is immutable.
	p, e = scanPublication(tx.QueryRowContext(ctx, `SELECT `+publicationColumns+` FROM snapshot_publications WHERE id=$1 AND project_id=$2 FOR SHARE`, publication, project))
	if e != nil {
		return empty, false, e
	}
	export, e := loadPublicationCommand(ctx, tx, p)
	if e != nil {
		return empty, false, e
	}
	completion, e := loadPublicationCompletion(ctx, tx, p, export, false)
	if e != nil {
		return empty, false, e
	}
	if e = publicationRestoreAvailable(ctx, tx, p); e != nil {
		return empty, false, e
	}
	if e = publicationNotTombstoned(ctx, tx, p.ID); e != nil {
		return empty, false, e
	}
	source, e := verifiedRestoreSource(p, r.Manifest, completion)
	if e != nil {
		return empty, false, e
	}
	ids := make([]string, 4)
	for i := range ids {
		ids[i], e = id()
		if e != nil {
			return empty, false, e
		}
	}
	machine, op, assignment, event := ids[0], ids[1], ids[2], ids[3]
	var nonce [32]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return empty, false, e
	}
	identity := &guestbootstrap.RestoreIdentity{Version: 1, SnapshotID: snapshot, MachineID: machine, OperationID: op, Nonce: hex.EncodeToString(nonce[:])}
	command := Command{RestoreProjectID: project, PublicationRestore: &source, Version: 4, Action: "machine.restore.publication", SnapshotID: snapshot, SnapshotManifestSHA256: r.ManifestSHA256, RestoreIdentity: identity, MachineID: machine, OperationID: op, AssignmentID: assignment, NodeID: node, NodeGeneration: generation, Epoch: 1, Generation: 1, Template: spec, Artifacts: json.RawMessage(manifest), ReservedVCPUs: spec.VCPUs, ReservedMemoryMiB: memory, ReservedDiskMiB: disk}
	if !command.Valid() {
		return empty, false, ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.restore.publication',$3,$4,$5)`, op, project, key, h, string(raw)); e != nil {
		return empty, false, e
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `INSERT INTO machines(id,project_id,template_id,operation_id,assignment_id,node_id,node_generation_sha256,generation,assignment_epoch,desired_state,observed_state,current_operation_id) VALUES($1,$2,$3,$4,$5,$6,$7,1,1,'running','pending',$4) RETURNING `+machineColumns, machine, project, r.TemplateID, op, assignment, node, generation))
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_reservations(machine_id,node_id,project_id,vcpus,memory_mib,disk_mib) VALUES($1,$2,$3,$4,$5,$6)`, machine, node, project, spec.VCPUs, memory, disk); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256) VALUES($1,$2,$3,$4,1,1,$5)`, op, machine, node, assignment, generation); e != nil {
		return empty, false, e
	}
	encoded, _ := json.Marshal(command)
	if _, e = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,payload) VALUES($1,$2,'operation.requested',$3)`, event, op, string(encoded)); e != nil {
		return empty, false, e
	}
	m, result, e := admissionResult(m)
	if e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_incarnations SET admission_result=$2 WHERE operation_id=$1`, op, result); e != nil {
		return empty, false, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO publication_restore_references(operation_id,publication_id,machine_id,node_id,project_id,issuer_user_id,staging_mib) VALUES($1,$2,$3,$4,$5,$6,$7)`, op, publication, machine, node, project, actor, PublicationStagingMiB); e != nil {
		return empty, false, e
	}
	voids, e := upgradeevents.VoidPlacement(ctx, tx, node)
	if e != nil {
		return empty, false, e
	}
	events := append([]audit.Event{audit.User(actor, "publication.restore", audit.OutcomeAccepted).Target(project, publication).Operation(op).With("machine_id", machine)}, voids...)
	return confirmedAdmission(m, false, audit.RecordAndCommit(ctx, tx, events...))
}

func publicationRestoreCandidates(ctx context.Context, tx *sql.Tx, project string, quota Quota, spec TemplateSpec) ([]string, error) {
	u, e := usage(ctx, tx, "project_id", project)
	if e != nil {
		return nil, e
	}
	if u.Machines >= quota.Machines || spec.VCPUs > quota.VCPUs-u.VCPUs || spec.MemoryMiB+spec.OverheadMiB > quota.MemoryMiB-u.MemoryMiB || spec.DiskMiB+spec.SnapshotMiB+PublicationStagingMiB > quota.DiskMiB-u.DiskMiB {
		return nil, ErrQuotaExceeded
	}
	rows, e := tx.QueryContext(ctx, `SELECT n.id FROM nodes n JOIN node_capacities c ON c.node_id=n.id WHERE n.pool=$1 AND NOT c.maintenance ORDER BY n.id LIMIT 1001`, spec.Pool)
	if e != nil {
		return nil, e
	}
	var candidates []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			rows.Close()
			return nil, e
		}
		candidates = append(candidates, id)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	if len(candidates) > 1000 {
		return nil, ErrNoCapacity
	}
	return candidates, nil
}
