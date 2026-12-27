package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"math"
	"time"
)

type RuntimeObservation struct {
	ReportKey     string                       `json:"report_key"`
	OperationID   string                       `json:"operation_id"`
	CommandSHA256 string                       `json:"command_sha256"`
	ObservedAt    time.Time                    `json:"observed_at"`
	Status        hostruntime.PersistentStatus `json:"status"`
}
type ObservationReceipt struct {
	ReportKey        string    `json:"report_key"`
	OperationID      string    `json:"operation_id"`
	MachineID        string    `json:"machine_id"`
	NodeID           string    `json:"node_id"`
	CommandSHA       string    `json:"command_sha256"`
	ReportedState    string    `json:"reported_state"`
	ObservedState    string    `json:"observed_state"`
	Applied          bool      `json:"applied"`
	ReceivedAt       time.Time `json:"received_at"`
	ReservationsHeld bool      `json:"reservations_held"`
}

// MatchesRuntimeObservation binds the network, runtime profile and any
// resumed guest to this assignment. Callers also check status validity,
// operation identity and command digest.
func (c Command) MatchesRuntimeObservation(s hostruntime.PersistentStatus) bool {
	return s.NetworkMode == c.Template.EffectiveNetworkMode() &&
		commandRuntimeProfileMatches(c, s) && c.MatchesCheckpointRuntime(s)
}

// MatchesCheckpointRuntime checks the extra startup binding for same-RAM
// resumes. Callers separately validate the command and status structure.
// ValidObservation checks that the helper's fields agree with each other,
// but a different boot can supply internally consistent readiness evidence.
// Cold recovery starts a new boot. Warm observations must identify the
// resumed guest even when reporting its subsequent shutdown.
func (c Command) MatchesCheckpointRuntime(s hostruntime.PersistentStatus) bool {
	var m *checkpoint.Manifest
	var profile string
	var issued time.Time
	switch {
	case c.CheckpointResume != nil:
		r := c.CheckpointResume
		m, profile, issued = &r.Manifest, r.ProfileSHA256, r.IssuedAt
	case c.CheckpointTransition != nil:
		r := c.CheckpointTransition
		m, profile, issued = &r.Manifest, r.ProfileSHA256, r.IssuedAt
	default:
		return true
	}
	return s.GuestBootID == m.Source.GuestBootID && s.NetworkMode == m.Source.NetworkMode &&
		s.ProfileSHA256 == profile && !s.StartedAt.Before(issued) &&
		s.RuntimeProfile != nil && *s.RuntimeProfile == m.Resources && s.RuntimeProfileSHA256 == m.Source.RuntimeProfileSHA256
}

func (s *Store) ObserveRuntime(ctx context.Context, leaf *x509.Certificate, input RuntimeObservation) (ObservationReceipt, bool, error) {
	var empty ObservationReceipt
	if !commandID.MatchString(input.ReportKey) || !commandID.MatchString(input.OperationID) || !commandHash.MatchString(input.CommandSHA256) || input.ObservedAt.IsZero() || !input.Status.ValidObservation() || input.Status.OperationID != input.OperationID || input.Status.CommandSHA256 != input.CommandSHA256 {
		return empty, false, ErrInvalid
	}
	raw, e := json.Marshal(input)
	if e != nil || len(raw) > 65536 {
		return empty, false, ErrInvalid
	}
	hash := sha256.Sum256(raw)
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, false, e
	}
	defer tx.Rollback()
	node, e := resolveNode(ctx, tx, leaf)
	if e != nil {
		return empty, false, e
	}
	if e = authenticate(ctx, tx, leaf, node); e != nil {
		return empty, false, e
	}
	var oldHash, oldReceipt []byte
	e = tx.QueryRowContext(ctx, `SELECT request_sha256,receipt FROM machine_runtime_observations WHERE operation_id=$1 AND report_key=$2 AND node_id=$3`, input.OperationID, input.ReportKey, node).Scan(&oldHash, &oldReceipt)
	if e == nil {
		if !bytes.Equal(oldHash, hash[:]) {
			return empty, false, ErrConflict
		}
		if e = json.Unmarshal(oldReceipt, &empty); e != nil {
			return ObservationReceipt{}, false, e
		}
		return confirmedRelease(empty, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	binding, e := loadRuntimeBinding(ctx, tx, node, input.OperationID)
	c := binding.machine
	if e != nil {
		return empty, false, e
	}
	if binding.digest != input.CommandSHA256 || !binding.matchesStatus(input.Status, false) {
		return empty, false, ErrConflict
	}
	// Dedicated completion inserts the first authoritative observation under
	// the operation ID. Exact replays already returned above.
	dedicatedStartup := binding.startup != nil || c.CheckpointResume != nil || c.CheckpointTransition != nil
	if dedicatedStartup && input.ReportKey == c.OperationID {
		return empty, false, ErrConflict
	}
	spec := c.Template
	// Historical runtime reports validate the immutable command shape, not fresh
	// qualification: cleanup must remain reportable after authority is withdrawn.
	if !spec.QualifiedRuntimeProfile() {
		return empty, false, ErrInvalid
	}
	var acknowledged bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_command_receipts WHERE operation_id=$1 AND assignment_id=$2 AND node_id=$3 AND command_sha256=$4)`, c.OperationID, c.AssignmentID, node, input.CommandSHA256).Scan(&acknowledged); e != nil {
		return empty, false, e
	}
	if !acknowledged {
		return empty, false, ErrConflict
	}
	m, e := scanMachine(tx.QueryRowContext(ctx, `SELECT `+machineColumns+` FROM machines WHERE id=$1 AND node_id=$2 FOR UPDATE`, c.MachineID, node))
	if e != nil {
		return empty, false, e
	}
	if m.CurrentOperationID == c.OperationID && (m.AssignmentID != c.AssignmentID || m.AssignmentEpoch != c.Epoch || m.Generation != c.Generation || m.NodeGenerationSHA256 != c.NodeGeneration) {
		return empty, false, ErrConflict
	}
	// Recovery admission holds this same machine lock while publishing its
	// durable fence. A fresh late report must not turn the unresolved original
	// operation into success/failure or release compute after that fence.
	// Exact already-accepted observation replay above remains read-only.
	if c.Version == 5 {
		var fenced bool
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_ordinary_resume_recoveries WHERE resume_operation_id=$1)`, c.OperationID).Scan(&fenced); e != nil {
			return empty, false, e
		}
		if fenced {
			return empty, false, ErrConflict
		}
	}
	var held bool
	if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND node_id=$2 AND released_at IS NULL)`, m.ID, node).Scan(&held); e != nil {
		return empty, false, e
	}
	if !held && m.ObservedState != "deleted" {
		return empty, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return empty, false, e
	}
	now = now.UTC()
	if input.ObservedAt.After(now.Add(5*time.Second)) || input.ObservedAt.Before(input.Status.StartedAt) || (input.Status.StoppedAt != nil && input.ObservedAt.Before(*input.Status.StoppedAt)) {
		return empty, false, ErrInvalid
	}
	// JSON retains the exact helper timestamp; PostgreSQL timestamptz rounds to microseconds.
	var originalJSON []byte
	// Only dedicated completion can establish the original runtime identity.
	// An early generic report stays pending on the node for retry.
	originalQuery := `SELECT report FROM machine_runtime_observations WHERE operation_id=$1 ORDER BY received_at,report_key LIMIT 1`
	if dedicatedStartup {
		originalQuery = `SELECT report FROM machine_runtime_observations WHERE operation_id=$1 AND report_key=$1 AND applied_revision IS NOT NULL`
	}
	e = tx.QueryRowContext(ctx, originalQuery, c.OperationID).Scan(&originalJSON)
	if dedicatedStartup && errors.Is(e, sql.ErrNoRows) {
		return empty, false, ErrConflict
	}
	if e == nil {
		var original RuntimeObservation
		if json.Unmarshal(originalJSON, &original) != nil {
			return empty, false, ErrConflict
		}
		if dedicatedStartup && original.Status.GuestBootID != input.Status.GuestBootID {
			return empty, false, ErrConflict
		}
		if original.Status.ProfileSHA256 != input.Status.ProfileSHA256 || !original.Status.StartedAt.Equal(input.Status.StartedAt) {
			return empty, false, ErrConflict
		}
	} else if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	if !dedicatedStartup && input.Status.StartedSuccessfully() {
		var boot string
		e = tx.QueryRowContext(ctx, `SELECT report->'status'->>'guest_boot_id' FROM machine_runtime_observations WHERE operation_id=$1 AND COALESCE(report->'status'->>'guest_boot_id','')<>'' ORDER BY received_at,report_key LIMIT 1`, c.OperationID).Scan(&boot)
		if e == nil && boot != input.Status.GuestBootID {
			return empty, false, ErrConflict
		}
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return empty, false, e
		}
	}
	// Historical incarnations may acknowledge late evidence but can never mutate
	// the current head or its compute reservation.
	if m.CurrentOperationID != c.OperationID {
		receipt := ObservationReceipt{ReportKey: input.ReportKey, OperationID: c.OperationID, MachineID: m.ID, NodeID: node, CommandSHA: input.CommandSHA256, ReportedState: input.Status.State, ObservedState: m.ObservedState, Applied: false, ReceivedAt: now, ReservationsHeld: held}
		encoded, _ := json.Marshal(receipt)
		if _, e = tx.ExecContext(ctx, `INSERT INTO machine_runtime_observations(operation_id,report_key,machine_id,node_id,request_sha256,report,receipt,received_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, c.OperationID, input.ReportKey, m.ID, node, hash[:], string(raw), string(encoded), now); e != nil {
			return empty, false, e
		}
		return confirmedRelease(receipt, false, tx.Commit())
	}
	previousObserved := m.ObservedAt
	var priorAppliedJSON []byte
	e = tx.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE operation_id=$1 AND applied_revision=$2`, c.OperationID, m.ObservedRevision).Scan(&priorAppliedJSON)
	if e == nil {
		var prior RuntimeObservation
		if json.Unmarshal(priorAppliedJSON, &prior) != nil {
			return empty, false, ErrConflict
		}
		previousObserved = &prior.ObservedAt
	} else if !errors.Is(e, sql.ErrNoRows) {
		return empty, false, e
	}
	// Keep the pending stop key available for the exact shutdown proof.
	if binding.startup != nil {
		if input.Status.State == "stopped" {
			if !damageStopReport(input, input.ReportKey) || m.DesiredState != "stopped" || m.ObservedState != "running" {
				return empty, false, ErrConflict
			}
		} else if m.DesiredState == "stopped" {
			var reserved bool
			if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_stops WHERE create_operation_id=$1 AND operation_id=$2)`, c.OperationID, input.ReportKey).Scan(&reserved); e != nil {
				return empty, false, e
			}
			if reserved {
				return empty, false, ErrConflict
			}
		}
	}
	// A recovered runtime has an applied startup report even before its first poll.
	if binding.startup != nil && (previousObserved == nil || (input.Status.StoppedAt != nil && input.Status.StoppedAt.Before(*previousObserved))) {
		return empty, false, ErrConflict
	}
	applied := m.ObservedState != "cold_disposed" && m.ObservedState != "cold_target_recovered" && m.ObservedState != "cold_contained_recovered" && m.ObservedState != "resume_refused" && m.ObservedState != "recovery_required" && m.ObservedState != "suspended" && m.ObservedState != "resuming" && m.ObservedState != "stopped" && m.ObservedState != "deleted" && (input.Status.State == "stopped" || previousObserved == nil || input.ObservedAt.After(*previousObserved))
	if applied {
		// A terminal observation cannot be replaced. CompleteStop must be able
		// to match its embedded shutdown to the pending stop for this runtime.
		if shutdown := input.Status.Shutdown; shutdown != nil {
			var digest string
			e = tx.QueryRowContext(ctx, `SELECT command_sha256 FROM machine_stops
 WHERE machine_id=$1 AND operation_id=$2 AND create_operation_id=$3 AND node_id=$4
 AND completed_at IS NULL FOR UPDATE`, m.ID, shutdown.StopOperationID, c.OperationID, node).Scan(&digest)
			if errors.Is(e, sql.ErrNoRows) {
				return empty, false, ErrConflict
			}
			if e != nil {
				return empty, false, e
			}
			if digest != input.CommandSHA256 {
				return empty, false, ErrConflict
			}
		}
		if m.ObservedRevision == math.MaxInt64 {
			return empty, false, ErrConflict
		}
		m.ObservedRevision++
		m.ObservedState = input.Status.State
		if input.Status.State == "running" {
			if e = recordRunningInterval(ctx, tx, m.ID, m.Generation); e != nil {
				return empty, false, e
			}
		}
		_, e = tx.ExecContext(ctx, `UPDATE machines SET observed_state=$2,observed_at=$3,observed_revision=$4,runtime_started_at=$5,runtime_stopped_at=$6 WHERE id=$1`, m.ID, m.ObservedState, input.ObservedAt, m.ObservedRevision, input.Status.StartedAt, input.Status.StoppedAt)
		if e != nil {
			return empty, false, e
		}
	}
	if applied && c.Version == 4 {
		if e = supersedePublicationRestoreAbort(ctx, tx, c); e != nil {
			return empty, false, e
		}
	}
	// A successful restored runtime owns a durable private pair. The immutable
	// snapshot may now be deleted; failed/unknown boots retain their reference.
	if applied && c.Version == 3 && input.Status.StartedSuccessfully() {
		if _, e = tx.ExecContext(ctx, `UPDATE snapshot_restore_references SET released_at=COALESCE(released_at,$2) WHERE operation_id=$1`, c.OperationID, now); e != nil {
			return empty, false, e
		}
	}
	// Publication imports become private machine disks only after exact runtime
	// success. Unknown/failed imports retain staging and the remote GC reference.
	if applied && c.Version == 4 && input.Status.StartedSuccessfully() {
		if _, e = tx.ExecContext(ctx, `UPDATE publication_restore_references SET released_at=COALESCE(released_at,$2) WHERE operation_id=$1 AND machine_id=$3 AND publication_id=$4`, c.OperationID, now, c.MachineID, c.PublicationRestore.PublicationID); e != nil {
			return empty, false, e
		}
	}
	// Verified cleanup after a failed boot releases only this current
	// incarnation's compute. Disk ownership remains until explicit deletion.
	if applied && input.Status.State == "stopped" && !input.Status.StartedSuccessfully() {
		if _, e = tx.ExecContext(ctx, `UPDATE machine_reservations r SET compute_released_at=COALESCE(r.compute_released_at,$2) FROM machines m WHERE r.machine_id=$1 AND m.id=r.machine_id AND m.current_operation_id=$3 AND r.released_at IS NULL`, m.ID, now, c.OperationID); e != nil {
			return empty, false, e
		}
	}
	// Creation result is historical; it is never reopened by later observations.
	var operationState string
	var operationRevision int64
	e = tx.QueryRowContext(ctx, `SELECT status,revision FROM operations WHERE id=$1 FOR UPDATE`, c.OperationID).Scan(&operationState, &operationRevision)
	if e != nil {
		return empty, false, e
	}
	var targets []string
	if input.Status.StartedSuccessfully() {
		if operationState == "pending" {
			targets = []string{"running", "succeeded"}
		} else if operationState == "running" {
			targets = []string{"succeeded"}
		}
	} else if input.Status.State == "stopped" && (operationState == "pending" || operationState == "running") {
		targets = []string{"failed"}
	}
	for _, target := range targets {
		if operationRevision == math.MaxInt64 {
			return empty, false, ErrConflict
		}
		next := operationRevision + 1
		key := "runtime:" + input.ReportKey + ":" + target
		_, e = tx.ExecContext(ctx, `UPDATE operations SET status=$2,revision=$3,observed_state=$4 WHERE id=$1`, c.OperationID, target, next, string(raw))
		if e != nil {
			return empty, false, e
		}
		_, e = tx.ExecContext(ctx, `INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status,observed_state) VALUES($1,$2,$3,$4,$5,$6,$7)`, c.OperationID, key, hash[:], operationRevision, next, target, string(raw))
		if e != nil {
			return empty, false, e
		}
		payload, _ := json.Marshal(map[string]any{"operation_id": c.OperationID, "revision": next, "status": target})
		if e = observationEvent(ctx, tx, c.OperationID, "operation.transitioned", next, payload); e != nil {
			return empty, false, e
		}
		operationRevision = next
	}
	receipt := ObservationReceipt{ReportKey: input.ReportKey, OperationID: c.OperationID, MachineID: m.ID, NodeID: node, CommandSHA: input.CommandSHA256, ReportedState: input.Status.State, ObservedState: m.ObservedState, Applied: applied, ReceivedAt: now, ReservationsHeld: held}
	var appliedRevision any
	if applied {
		appliedRevision = m.ObservedRevision
	}
	encoded, _ := json.Marshal(receipt)
	_, e = tx.ExecContext(ctx, `INSERT INTO machine_runtime_observations(operation_id,report_key,machine_id,node_id,request_sha256,report,receipt,received_at,applied_revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, c.OperationID, input.ReportKey, m.ID, node, hash[:], string(raw), string(encoded), now, appliedRevision)
	if e != nil {
		return empty, false, e
	}
	if applied {
		payload, _ := json.Marshal(map[string]any{"machine_id": m.ID, "operation_id": c.OperationID, "observed_revision": m.ObservedRevision, "observed_state": m.ObservedState, "observed_at": input.ObservedAt, "reservations_held": true})
		if e = observationEvent(ctx, tx, c.OperationID, "machine.runtime_observed", m.ObservedRevision, payload); e != nil {
			return empty, false, e
		}
	}
	return confirmedRelease(receipt, false, tx.Commit())
}
func observationEvent(ctx context.Context, tx *sql.Tx, operation, kind string, revision int64, payload []byte) error {
	event, e := id()
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload) VALUES($1,$2,$3,$4,$5)`, event, operation, kind, revision, string(payload))
	return e
}

func runtimeProfileMatches(t TemplateSpec, s hostruntime.PersistentStatus) bool {
	if t.RuntimeProfileSHA256 != s.RuntimeProfileSHA256 || (t.RuntimeProfile == nil) != (s.RuntimeProfile == nil) {
		return false
	}
	return t.RuntimeProfile == nil || *t.RuntimeProfile == *s.RuntimeProfile
}

// Checkpoint resumes explicitly bind the effective manifest shape. Other command
// versions retain their original omitted-versus-explicit profile semantics.
func commandRuntimeProfileMatches(c Command, s hostruntime.PersistentStatus) bool {
	if c.ColdOrigin != nil {
		shape := c.Template.EffectiveRuntimeProfile()
		return s.ProfileSHA256 == c.ColdOrigin.TargetProfileSHA256 && s.RuntimeProfile != nil && *s.RuntimeProfile == shape && s.RuntimeProfileSHA256 == shape.SHA256()
	}
	if c.Version == 7 {
		return c.CheckpointTransition != nil && s.ProfileSHA256 == c.CheckpointTransition.ProfileSHA256 && s.RuntimeProfile != nil && *s.RuntimeProfile == c.CheckpointTransition.Manifest.Resources && s.RuntimeProfileSHA256 == c.CheckpointTransition.Manifest.Source.RuntimeProfileSHA256
	}
	if c.Version == 6 {
		return c.CheckpointColdRecovery != nil && s.RuntimeProfile != nil && *s.RuntimeProfile == c.CheckpointColdRecovery.Abort.Command.Resume.Manifest.Resources && s.RuntimeProfileSHA256 == c.CheckpointColdRecovery.Abort.Command.Resume.Manifest.Source.RuntimeProfileSHA256
	}
	if c.Version == 5 {
		return c.CheckpointResume != nil && s.RuntimeProfile != nil && *s.RuntimeProfile == c.CheckpointResume.Manifest.Resources && s.RuntimeProfileSHA256 == c.CheckpointResume.Manifest.Source.RuntimeProfileSHA256
	}
	return runtimeProfileMatches(c.Template, s)
}
