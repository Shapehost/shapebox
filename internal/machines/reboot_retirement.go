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
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type RebootRegistration struct {
	Registration hostruntime.RecoveryRootRegistration `json:"registration"`
	Graph        hostruntime.RecoveryGraph            `json:"graph"`
}
type RebootFence struct {
	Version              int                      `json:"version"`
	OperationID          string                   `json:"operation_id"`
	Epoch                int64                    `json:"epoch"`
	RegistrationSHA256   string                   `json:"registration_sha256"`
	GraphSHA256          string                   `json:"graph_sha256"`
	Reservation          RebootReservationBinding `json:"reservation"`
	SelectedOwnerIDs     []string                 `json:"selected_owner_ids"`
	SelectedOperationIDs []string                 `json:"selected_operation_ids"`
	// Fence v2 fields (design §5.2): the generation-set scope, the exact
	// owner lineages and the undelivered bindings. Version 1 never carries them.
	OldGenerationsSHA256   string                     `json:"old_generations_sha256,omitempty"`
	Lineages               []RebootOwnerLineage       `json:"lineages,omitempty"`
	UndeliveredTransitions []RebootUndeliveredBinding `json:"undelivered_transitions,omitempty"`
}

// rebootFenceHash is the v1 fence digest. A fence v2 has no digest ("", which
// never equals a command's FenceSHA256), so no v2 fence binds a command.
func rebootFenceHash(f RebootFence) string {
	// Step 2 gate (design §7): fence v2 is refused.
	if f.version2() {
		return ""
	}
	raw, _ := json.Marshal(f)
	sum := sha256.Sum256(append([]byte(rebootFenceDomainV1+"\x00"), raw...))
	return hex.EncodeToString(sum[:])
}
func rebootUnfenced(ctx context.Context, tx *sql.Tx, machine string) error {
	var locked string
	if e := tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1 FOR SHARE`, machine).Scan(&locked); e != nil {
		return e
	}
	var fenced bool
	e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reboot_retirements WHERE machine_id=$1)`, machine).Scan(&fenced)
	if e != nil {
		return e
	}
	if fenced {
		return ErrConflict
	}
	return nil
}

// RegisterRebootRoot is administrator observation, never execution authority.
func (s *Store) RegisterRebootRoot(ctx context.Context, actor string, input RebootRegistration) error {
	// Step 2 gate (design §7): typed refusal of version 3, before any row.
	if e := rebootV3Refusal(input, ErrInvalid); e != nil {
		return e
	}
	r, g := input.Registration, input.Graph
	if !r.ValidFor(g) || !time.Now().UTC().Before(r.ExpiresAt) || r.IssuedAt.After(time.Now().UTC().Add(5*time.Second)) {
		return ErrInvalid
	}
	raw, _ := json.Marshal(input)
	if len(raw) > 2*hostruntime.MaxRebootContractBytes {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return e
	}
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, r.NodeID).Scan(&node); e != nil {
		return e
	}
	var prior string
	e = tx.QueryRowContext(ctx, `SELECT registration_sha256 FROM node_recovery_registrations WHERE id=$1`, r.RegistrationID).Scan(&prior)
	if e == nil {
		if prior != r.SHA256() {
			return ErrConflict
		}
		return tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	closure, e := validateRebootOwnership(ctx, tx, r, g)
	if e != nil {
		return e
	}
	rr, _ := json.Marshal(r)
	gg, _ := json.Marshal(g)
	cc, _ := json.Marshal(closure)
	if _, e = tx.ExecContext(ctx, `INSERT INTO node_recovery_registrations(id,node_id,issuer_id,registration_sha256,registration,graph,ownership_closure) VALUES($1,$2,$3,$4,$5,$6,$7)`, r.RegistrationID, r.NodeID, actor, r.SHA256(), string(rr), string(gg), string(cc)); e != nil {
		return e
	}
	// SEC-07 (audit design §2.2, reboot.*): the administrator who registered
	// the root, as the last step; an exact replay above records nothing.
	return audit.RecordAndCommit(ctx, tx, audit.Admin(actor, "reboot.root.register", audit.OutcomeSucceeded).Target("", r.NodeID).With("registration_id", r.RegistrationID, "registration_sha256", r.SHA256(), "graph_sha256", g.SHA256()))
}
func loadRebootRegistration(ctx context.Context, tx *sql.Tx, id string) (RebootRegistration, RebootOwnershipClosure, error) {
	var in RebootRegistration
	var closure RebootOwnershipClosure
	var rr, gg, cc []byte
	e := tx.QueryRowContext(ctx, `SELECT registration,graph,ownership_closure FROM node_recovery_registrations WHERE id=$1`, id).Scan(&rr, &gg, &cc)
	if e != nil {
		return in, closure, e
	}
	if json.Unmarshal(rr, &in.Registration) != nil || json.Unmarshal(gg, &in.Graph) != nil || json.Unmarshal(cc, &closure) != nil {
		return RebootRegistration{}, closure, ErrConflict
	}
	// Step 2 gate (design §7): every path that loads a stored registration
	// refuses version 3 (and closure v2) typed, before any command decode.
	if e := rebootStoredV3Refusal(in, closure); e != nil {
		return RebootRegistration{}, RebootOwnershipClosure{}, e
	}
	if !in.Registration.ValidFor(in.Graph) {
		return RebootRegistration{}, closure, ErrConflict
	}
	return in, closure, nil
}

// ConfirmRebootRoot requires the original authenticated node identity and the
// exact current helper generation. Project actors cannot confirm a root.
func (s *Store) ConfirmRebootRoot(ctx context.Context, leaf *x509.Certificate, id, registrationHash string, current hostruntime.GenerationObservation) error {
	if !current.Valid() {
		return ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	// Bind the node before the registration is loaded: an unknown
	// registration answers like another node's (SEC-67, the SEC-61 rule),
	// and another node never reaches the stored version gate or the decode.
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM node_recovery_registrations WHERE id=$1`, id).Scan(&node); e != nil {
		return nodeRecord(e)
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return e
	}
	in, _, e := loadRebootRegistration(ctx, tx, id)
	if e != nil {
		return e
	}
	r := in.Registration
	if r.NodeID != node {
		return ErrUnauthorized
	}
	if registrationHash != r.SHA256() || current.SHA256 != r.CurrentGenerationSHA256 || !time.Now().UTC().Before(r.ExpiresAt) {
		return ErrConflict
	}
	if _, e = validateRebootOwnership(ctx, tx, r, in.Graph); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE node_recovery_registrations SET node_confirmed_at=clock_timestamp() WHERE id=$1`, id); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) AdmitRebootRetirement(ctx context.Context, actor, project, machine, registrationID, key string, acknowledged bool) (hostruntime.RebootRetirementCommand, error) {
	var empty hostruntime.RebootRetirementCommand
	if !acknowledged || !text(key, 256) || !commandID.MatchString(machine) || !commandID.MatchString(registrationID) {
		return empty, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if e = member(ctx, tx, actor, project, true); e != nil {
		return empty, e
	}
	if e = bodyRecordOwned(ctx, tx, ownedRebootRegistration, registrationID, machine, project); e != nil {
		return empty, e
	}
	in, original, e := loadRebootRegistration(ctx, tx, registrationID)
	if errors.Is(e, sql.ErrNoRows) {
		// Absence gives a project caller no node-registry existence signal.
		return empty, ErrUnauthorized
	}
	if e != nil {
		return empty, e
	}
	r, g := in.Registration, in.Graph
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, r.NodeID).Scan(&node); e != nil {
		return empty, e
	}
	var raw []byte
	e = tx.QueryRowContext(ctx, `SELECT command FROM machine_reboot_retirements WHERE project_id=$1 AND request_key=$2`, project, key).Scan(&raw)
	if e == nil {
		var c hostruntime.RebootRetirementCommand
		if json.Unmarshal(raw, &c) != nil || !c.ValidFor(g) || c.MachineID != machine || c.Registration.RegistrationID != registrationID {
			return empty, ErrConflict
		}
		if e = tx.Commit(); e != nil {
			return empty, e
		}
		return c, nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, e
	}
	var confirmed bool
	if e = tx.QueryRowContext(ctx, `SELECT node_confirmed_at>clock_timestamp()-interval '30 seconds' FROM node_recovery_registrations WHERE id=$1 AND node_confirmed_at IS NOT NULL`, registrationID).Scan(&confirmed); e != nil || !confirmed || !time.Now().UTC().Before(r.ExpiresAt) {
		return empty, ErrConflict
	}
	closure, e := validateRebootOwnership(ctx, tx, r, g)
	if e != nil {
		return empty, e
	}
	if e = validateRebootClosureProgress(ctx, tx, in, original, closure); e != nil {
		return empty, e
	}
	var reservation RebootReservationBinding
	for _, v := range closure.Reservations {
		if v.MachineID == machine && v.ProjectID == project {
			reservation = v
		}
	}
	if reservation.MachineID == "" {
		return empty, ErrUnauthorized
	}
	var predecessor *hostruntime.RebootRetirementCommand
	var priorRaw []byte
	var priorComplete bool
	e = tx.QueryRowContext(ctx, `SELECT command,result IS NOT NULL FROM machine_reboot_retirements WHERE machine_id=$1 AND superseded_at IS NULL FOR UPDATE`, machine).Scan(&priorRaw, &priorComplete)
	if e == nil {
		var prior hostruntime.RebootRetirementCommand
		if priorComplete || json.Unmarshal(priorRaw, &prior) != nil || !prior.ValidFor(g) || prior.Registration.RegistrationID == registrationID || prior.Registration.NodeID != r.NodeID || prior.Registration.RootDescriptorSHA256 != r.RootDescriptorSHA256 || prior.Registration.OldGenerationSHA256 != r.OldGenerationSHA256 || (time.Now().UTC().Before(prior.Registration.ExpiresAt) && prior.Registration.CurrentGeneration.BootID == r.CurrentGeneration.BootID) {
			return empty, ErrConflict
		}
		predecessor = &prior
	} else if !errors.Is(e, sql.ErrNoRows) {
		return empty, e
	}

	if busy, e := rebootRetirementBusy(ctx, tx, project, machine); e != nil {
		return empty, e
	} else if busy {
		return empty, ErrConflict
	}
	op, e := id()
	if e != nil {
		return empty, e
	}
	var epoch int64
	if e = tx.QueryRowContext(ctx, `INSERT INTO node_recovery_epochs(node_id,epoch) VALUES($1,1) ON CONFLICT(node_id) DO UPDATE SET epoch=node_recovery_epochs.epoch+1 RETURNING epoch`, r.NodeID).Scan(&epoch); e != nil {
		return empty, e
	}
	fence := RebootFence{Version: 1, OperationID: op, Epoch: epoch, RegistrationSHA256: r.SHA256(), GraphSHA256: g.SHA256(), Reservation: reservation}
	selected := map[string]bool{}
	for _, o := range g.Owners {
		if o.ProjectID == project && o.MachineID == machine {
			fence.SelectedOwnerIDs = append(fence.SelectedOwnerIDs, o.OwnerOperationID)
			selected[o.OwnerOperationID] = true
		}
	}
	for _, n := range g.Nodes {
		if n.Route != nil && selected[n.Route.Owner] {
			fence.SelectedOperationIDs = append(fence.SelectedOperationIDs, n.Route.OperationID)
		}
	}
	sort.Strings(fence.SelectedOwnerIDs)
	sort.Strings(fence.SelectedOperationIDs)
	c := hostruntime.RebootRetirementCommand{Version: r.Version, OperationID: op, ProjectID: project, MachineID: machine, SelectedOwnerIDs: fence.SelectedOwnerIDs, SelectedOperationIDs: fence.SelectedOperationIDs, Registration: r, RegistrationSHA256: r.SHA256(), FenceEpoch: epoch, FenceSHA256: rebootFenceHash(fence), IssuedAt: time.Now().UTC(), ProcessStateLossAcknowledged: true}
	if predecessor != nil {
		c.Predecessor = &hostruntime.RebootRetirementPredecessor{OperationID: predecessor.OperationID, CommandSHA256: predecessor.SHA256For(g)}
		if !c.Supersedes(*predecessor, g) {
			return empty, ErrConflict
		}
		if _, e = tx.ExecContext(ctx, `UPDATE machine_reboot_retirements SET superseded_at=clock_timestamp() WHERE operation_id=$1 AND superseded_at IS NULL AND result IS NULL`, predecessor.OperationID); e != nil {
			return empty, e
		}
	}
	if !c.ValidFor(g) {
		return empty, ErrConflict
	}
	fr, _ := json.Marshal(fence)
	cr, _ := json.Marshal(c)
	if _, e = tx.ExecContext(ctx, `INSERT INTO machine_reboot_retirements(operation_id,registration_id,node_id,machine_id,project_id,issuer_id,request_key,fence_epoch,fence_sha256,fence,command) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, op, registrationID, r.NodeID, machine, project, actor, key, epoch, c.FenceSHA256, string(fr), string(cr)); e != nil {
		return empty, e
	}
	if predecessor == nil {
		if _, e = tx.ExecContext(ctx, `UPDATE machines SET desired_state='reboot_fenced',observed_state='reboot_fenced',desired_revision=desired_revision+1,observed_revision=observed_revision+1,observed_at=clock_timestamp() WHERE id=$1`, machine); e != nil {
			return empty, e
		}
	}
	// SEC-07 (audit design §2.2, reboot.*): the project writer who
	// acknowledged the process-state loss, as the last step. A superseding
	// retirement names the one it replaced; a keyed replay records nothing.
	ev := audit.User(actor, "reboot.retire", audit.OutcomeAccepted).Target(project, machine).Operation(op).With("registration_id", registrationID, "fence_epoch", epoch)
	if predecessor != nil {
		ev = ev.With("superseded_operation_id", predecessor.OperationID)
	}
	if e = audit.RecordAndCommit(ctx, tx, ev); e != nil {
		return empty, e
	}
	return c, nil
}

// rebootRetirementBusy reports unfinished machine authority that a reboot
// fence would strand. Unfinished checkpoint resume retirement/disposal and
// ordinary recovery/disposal/cleanup authority (migrations 0048-0057) may be
// attached to a checkpoint whose own state is already running or retired, so
// each needs a durable result before the fence. A started publication
// tombstone collection (0058/0059) of this machine's publications is
// unfinished remote deletion authority too. Callers hold the machine FOR
// UPDATE, which serializes with grant paths and collection hand-out.
func rebootRetirementBusy(ctx context.Context, tx *sql.Tx, project, machine string) (bool, error) {
	var busy bool
	e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_checkpoints WHERE machine_id=$1 AND state NOT IN('running','suspended','retired','suspend_aborted')) OR EXISTS(SELECT 1 FROM operations WHERE project_id=$2 AND status IN('pending','running') AND desired_state->>'machine_id'=$1)
 OR EXISTS(SELECT 1 FROM checkpoint_resume_retirements x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL AND x.refusal IS NULL)
 OR EXISTS(SELECT 1 FROM checkpoint_resume_disposals x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL)
 OR EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_recoveries x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL)
 OR EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_disposals x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL)
 OR EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_cleanups x JOIN machine_checkpoints c ON c.id=x.checkpoint_id WHERE c.machine_id=$1 AND x.result IS NULL)
 OR EXISTS(SELECT 1 FROM snapshot_publication_tombstones t JOIN snapshot_publications p ON p.id=t.publication_id JOIN disk_snapshots d ON d.id=p.snapshot_id WHERE d.source_machine_id=$1 AND t.revoked_at IS NULL AND t.collection_started_at IS NOT NULL AND t.collected_at IS NULL)`, machine, project).Scan(&busy)
	return busy, e
}

func (s *Store) AuthorizeRebootRetirement(ctx context.Context, leaf *x509.Certificate, operation string) (hostruntime.RebootRetirementExecution, error) {
	return s.authorizeReboot(ctx, leaf, operation, false, nil)
}
func (s *Store) AuthorizeRebootPreparation(ctx context.Context, leaf *x509.Certificate, operation string) (hostruntime.RebootRetirementExecution, error) {
	return s.authorizeReboot(ctx, leaf, operation, true, nil)
}
func (s *Store) AuthorizePreparedReboot(ctx context.Context, leaf *x509.Certificate, prepared hostruntime.RebootPreparation) (hostruntime.RebootRetirementExecution, error) {
	return s.authorizeReboot(ctx, leaf, prepared.OperationID, false, &prepared)
}
func (s *Store) authorizeReboot(ctx context.Context, leaf *x509.Certificate, operation string, preparing bool, prepared *hostruntime.RebootPreparation) (hostruntime.RebootRetirementExecution, error) {
	var out hostruntime.RebootRetirementExecution
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return out, e
	}
	defer tx.Rollback()
	// Unlocked pre-check: a certificate that is not the retirement's current
	// node identity is refused before the retirement row lock and the graph
	// decode, so another node naming a real retirement never holds that lock
	// (SEC-67, the SEC-05 review shape). It refuses a subset of what
	// authenticate refuses below; authenticate still locks and re-checks.
	var node string
	if e = tx.QueryRowContext(ctx, `SELECT node_id FROM machine_reboot_retirements WHERE operation_id=$1 AND superseded_at IS NULL`, operation).Scan(&node); e != nil {
		return out, nodeRecord(e)
	}
	if resolved, e := resolveNode(ctx, tx, leaf); e != nil {
		return out, e
	} else if resolved != node {
		return out, ErrUnauthorized
	}
	var raw []byte
	var registrationID string
	if e = tx.QueryRowContext(ctx, `SELECT command,registration_id FROM machine_reboot_retirements WHERE operation_id=$1 AND superseded_at IS NULL FOR UPDATE`, operation).Scan(&raw, &registrationID); e != nil {
		return out, nodeRecord(e)
	}
	in, _, e := loadRebootRegistration(ctx, tx, registrationID)
	if e != nil {
		return out, e
	}
	out.Graph = in.Graph
	if json.Unmarshal(raw, &out.Command) != nil || !out.Command.ValidFor(out.Graph) {
		return hostruntime.RebootRetirementExecution{}, ErrConflict
	}
	if e = authenticate(ctx, tx, leaf, in.Registration.NodeID); e != nil {
		return hostruntime.RebootRetirementExecution{}, e
	}
	if s.signer == nil {
		return hostruntime.RebootRetirementExecution{}, ErrNoCapacity
	}
	now := time.Now().UTC()
	// Expired registration may only replay an already completed CP receipt;
	// it never mints new helper execution authority.
	if !now.Before(in.Registration.ExpiresAt) {
		return hostruntime.RebootRetirementExecution{}, ErrConflict
	}
	expires := now.Add(30 * time.Second)
	if in.Registration.ExpiresAt.Before(expires) {
		expires = in.Registration.ExpiresAt
	}
	if preparing || prepared != nil {
		var completed bool
		if e = tx.QueryRowContext(ctx, `SELECT completed_at IS NOT NULL FROM machine_reboot_retirements WHERE operation_id=$1`, operation).Scan(&completed); e != nil {
			return hostruntime.RebootRetirementExecution{}, e
		}
		if completed {
			return hostruntime.RebootRetirementExecution{}, ErrConflict
		}
	}
	if preparing {
		expires = now.Add(executiongrant.RebootPreparationMaxLifetime)
		if in.Registration.ExpiresAt.Before(expires) {
			expires = in.Registration.ExpiresAt
		}
		out.Grant, e = s.signer.SignRebootPreparation(out.Command.SHA256For(out.Graph), in.Registration.NodeID, in.Registration.CurrentGenerationSHA256, operation, now, expires)
	} else if prepared != nil {
		if !prepared.ValidFor(out.Command, out.Graph) || prepared.ReadyAt.After(now.Add(5*time.Second)) || !now.Before(prepared.ExpiresAt) {
			return hostruntime.RebootRetirementExecution{}, ErrConflict
		}
		if prepared.ExpiresAt.Before(expires) {
			expires = prepared.ExpiresAt
		}
		out.Grant, e = s.signer.SignCheckpoint(executiongrant.RebootPreparedRetirementScope, prepared.SHA256(), in.Registration.NodeID, in.Registration.CurrentGenerationSHA256, operation, now, expires)
	} else {
		out.Grant, e = s.signer.SignCheckpoint(executiongrant.RebootRetirementScope, out.Command.SHA256For(out.Graph), in.Registration.NodeID, in.Registration.CurrentGenerationSHA256, operation, now, expires)
	}
	if e != nil {
		return hostruntime.RebootRetirementExecution{}, e
	}
	if e = tx.Commit(); e != nil {
		return hostruntime.RebootRetirementExecution{}, e
	}
	return out, nil
}

// CompleteRebootRetirement releases only the selected machine's compute. The
// immutable fence and original disk/checkpoint/logical holds remain in force.
func (s *Store) CompleteRebootRetirement(ctx context.Context, leaf *x509.Certificate, operation string, result hostruntime.RebootRetirementResult) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var node, project, machine, registrationID string
	if e = tx.QueryRowContext(ctx, `SELECT node_id,project_id,machine_id,registration_id FROM machine_reboot_retirements WHERE operation_id=$1`, operation).Scan(&node, &project, &machine, &registrationID); e != nil {
		return nodeRecord(e)
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return e
	}
	var locked string
	if e = tx.QueryRowContext(ctx, `SELECT project_id FROM project_quotas WHERE project_id=$1 FOR UPDATE`, project).Scan(&locked); e != nil {
		return e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, node).Scan(&locked); e != nil {
		return e
	}
	var commandRaw, fenceRaw, priorRaw []byte
	if e = tx.QueryRowContext(ctx, `SELECT command,fence,result FROM machine_reboot_retirements WHERE operation_id=$1 AND superseded_at IS NULL FOR UPDATE`, operation).Scan(&commandRaw, &fenceRaw, &priorRaw); e != nil {
		return e
	}
	in, _, e := loadRebootRegistration(ctx, tx, registrationID)
	if e != nil {
		return e
	}
	var c hostruntime.RebootRetirementCommand
	var fence RebootFence
	if json.Unmarshal(commandRaw, &c) != nil || json.Unmarshal(fenceRaw, &fence) != nil || !c.ValidFor(in.Graph) || c.FenceSHA256 != rebootFenceHash(fence) || !result.ValidFor(c, in.Graph) {
		return ErrConflict
	}
	raw, _ := json.Marshal(result)
	if len(priorRaw) > 0 {
		var prior hostruntime.RebootRetirementResult
		if json.Unmarshal(priorRaw, &prior) != nil {
			return ErrConflict
		}
		canonical, _ := json.Marshal(prior)
		if !bytes.Equal(canonical, raw) {
			return ErrConflict
		}
		return tx.Commit()
	}
	var reservation RebootReservationBinding
	reservation.MachineID = machine
	reservation.ProjectID = project
	reservation.NodeID = node
	if e = tx.QueryRowContext(ctx, `SELECT vcpus,memory_mib,disk_mib,compute_released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1 AND project_id=$2 AND node_id=$3 AND released_at IS NULL AND disk_released_at IS NULL FOR UPDATE`, machine, project, node).Scan(&reservation.VCPUs, &reservation.MemoryMiB, &reservation.DiskMiB, &reservation.ComputeReleased); e != nil {
		return e
	}
	if reservation != fence.Reservation {
		return ErrConflict
	}
	if !reservation.ComputeReleased {
		update, e := tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=clock_timestamp(),reboot_compute_release_receipt=$2 WHERE machine_id=$1 AND compute_released_at IS NULL AND released_at IS NULL AND disk_released_at IS NULL`, machine, string(raw))
		if e != nil {
			return e
		}
		count, e := update.RowsAffected()
		if e != nil || count != 1 {
			return ErrConflict
		}
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machine_reboot_retirements SET result=$2,completed_at=clock_timestamp() WHERE operation_id=$1 AND result IS NULL`, operation, string(raw)); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `UPDATE machines SET observed_state='reboot_retired',observed_revision=observed_revision+1,observed_at=clock_timestamp() WHERE id=$1 AND desired_state='reboot_fenced' AND observed_state='reboot_fenced'`, machine); e != nil {
		return e
	}
	return tx.Commit()
}
