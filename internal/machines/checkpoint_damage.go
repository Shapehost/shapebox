package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CKP-10 slice S1 (docs/design/checkpoint-damaged-recovery.md §2.1, §7.1
// migration 0093): the control plane's half of the read-only damage
// diagnosis. A node whose refusal probe got no helper observation asks for a
// damage probe of its own resume; the CP issues a challenge and a grant, and
// records the helper's diagnosis append-only in checkpoint_damage_diagnoses.
// Nothing here changes a checkpoint, a machine or a hold: the diagnosis is
// evidence for the fence (S2) and for operators.

// checkpointDamageDiagnosisLimit bounds the diagnoses recorded for one
// checkpoint. With the D5 spacing between them this is hours of retries;
// a held checkpoint then keeps its evidence and asks for no more.
const checkpointDamageDiagnosisLimit = 64

// checkpointDamageReadLimit bounds the diagnoses one operator read returns.
const checkpointDamageReadLimit = 256

// SetCheckpointDamagePolicy configures the CKP-10 periods (§6 Q4). A zero
// field keeps its default; values outside the bounds are refused.
func (s *Store) SetCheckpointDamagePolicy(p checkpoint.DamagePolicy) error {
	p = p.WithDefaults()
	if !p.Valid() {
		return ErrInvalid
	}
	s.damagePolicy = &p
	return nil
}

func (s *Store) checkpointDamagePolicy() checkpoint.DamagePolicy {
	if s.damagePolicy == nil {
		return checkpoint.DefaultDamagePolicy()
	}
	return *s.damagePolicy
}

// checkpointDamageDue refuses a new diagnosis of checkpoint id while the
// latest one is younger than the D5 spacing, or once the limit is reached.
func checkpointDamageDue(ctx context.Context, tx *sql.Tx, id string, now time.Time, p checkpoint.DamagePolicy) error {
	var count int
	var latest sql.NullTime
	if e := tx.QueryRowContext(ctx, `SELECT count(*),max(recorded_at) FROM checkpoint_damage_diagnoses WHERE checkpoint_id=$1`, id).Scan(&count, &latest); e != nil {
		return e
	}
	if count >= checkpointDamageDiagnosisLimit || latest.Valid && now.Sub(latest.Time) < p.D5Spacing() {
		return ErrConflict
	}
	return nil
}

// CheckpointDamageProbe issues (or re-issues, while it is still valid) the
// damage probe challenge for the node's own resume operation and a grant for
// it. The resume must be the machine's current one, still pre-claim
// ('resuming' with compute held, as for the refusal probe), with no recorded
// refusal observation: a refusal the helper could answer is not damage
// evidence.
func (s *Store) CheckpointDamageProbe(ctx context.Context, leaf *x509.Certificate, operation, hash string) (hostruntime.CheckpointDamageProbe, executiongrant.Grant, error) {
	var q hostruntime.CheckpointDamageProbe
	var grant executiongrant.Grant
	if !commandID.MatchString(operation) || !commandHash.MatchString(hash) {
		return q, grant, ErrInvalid
	}
	if s.signer == nil {
		return q, grant, ErrNoCapacity
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return q, grant, e
	}
	defer tx.Rollback()
	var checkpointID string
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machine_checkpoints WHERE resume_operation_id=$1`, operation).Scan(&checkpointID); e != nil {
		return q, grant, ErrUnauthorized
	}
	r, e := checkpointNode(ctx, tx, leaf, checkpointID)
	if e != nil {
		return q, grant, e
	}
	if _, e = checkpointDiagnosisCurrent(ctx, tx, r); e != nil {
		return q, grant, e
	}
	if r.State != "resuming" || r.ResumeCommand.SHA256() != hash || r.RefusalObservation != nil {
		return q, grant, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return q, grant, e
	}
	now = now.UTC()
	if e = checkpointDamageDue(ctx, tx, r.ID, now, s.checkpointDamagePolicy()); e != nil {
		return q, grant, e
	}
	var raw []byte
	e = tx.QueryRowContext(ctx, `SELECT probe FROM checkpoint_damage_probes WHERE checkpoint_id=$1 FOR UPDATE`, r.ID).Scan(&raw)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return q, grant, e
	}
	var pending hostruntime.CheckpointDamageProbe
	answered := true
	if e == nil && json.Unmarshal(raw, &pending) == nil && pending.ValidAt(now) && sameCheckpointJSON(pending.Resume, r.ResumeCommand.CheckpointResume) {
		if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_damage_diagnoses WHERE challenge_id=$1)`, pending.ChallengeID).Scan(&answered); e != nil {
			return q, grant, e
		}
	}
	if !answered {
		// The pending challenge is still valid and unanswered: re-issue it.
		q = pending
	} else {
		challenge, e := id()
		if e != nil {
			return q, grant, e
		}
		q = hostruntime.CheckpointDamageProbe{Version: 1, ChallengeID: challenge, Trigger: checkpoint.DamageTriggerResumePreclaim, Resume: *r.ResumeCommand.CheckpointResume, IssuedAt: now, ExpiresAt: now.Add(hostruntime.CheckpointDamageProbeWindow)}
		if !q.Valid() {
			return hostruntime.CheckpointDamageProbe{}, executiongrant.Grant{}, ErrConflict
		}
		body, _ := json.Marshal(q)
		if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_damage_probes(checkpoint_id,challenge_id,probe,issued_at,expires_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT(checkpoint_id) DO UPDATE SET challenge_id=EXCLUDED.challenge_id,probe=EXCLUDED.probe,issued_at=EXCLUDED.issued_at,expires_at=EXCLUDED.expires_at`, r.ID, q.ChallengeID, string(body), q.IssuedAt, q.ExpiresAt); e != nil {
			return hostruntime.CheckpointDamageProbe{}, executiongrant.Grant{}, e
		}
	}
	grant, e = s.signer.SignCheckpoint(executiongrant.CheckpointDamageProbeScope, q.SHA256(), r.NodeID, r.ResumeCommand.NodeGeneration, operation, now, q.ExpiresAt)
	if e != nil {
		return hostruntime.CheckpointDamageProbe{}, executiongrant.Grant{}, e
	}
	if e = tx.Commit(); e != nil {
		return hostruntime.CheckpointDamageProbe{}, executiongrant.Grant{}, e
	}
	return q, grant, nil
}

func validDamageReport(o hostruntime.CheckpointDamageObservation) bool {
	if !o.ValidFor(o.Probe) {
		return false
	}
	_, ok := checkpoint.DamageRecoverySourceForManifest(o.Diagnosis, o.Probe.Resume.Manifest)
	return ok
}

// ObserveCheckpointDamage records the helper's diagnosis for the pending
// probe of the node's own checkpoint, once. A replay of the same observation
// answers replay=true; another observation for a recorded challenge is a
// conflict. It changes no checkpoint, machine or hold.
func (s *Store) ObserveCheckpointDamage(ctx context.Context, leaf *x509.Certificate, input hostruntime.CheckpointDamageObservation) (hostruntime.CheckpointDamageObservation, bool, error) {
	var zero hostruntime.CheckpointDamageObservation
	if !validDamageReport(input) {
		return zero, false, ErrInvalid
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return zero, false, e
	}
	defer tx.Rollback()
	r, e := checkpointNode(ctx, tx, leaf, input.Probe.Resume.Manifest.CheckpointID)
	if e != nil {
		return zero, false, e
	}
	var recorded []byte
	var recordedCheckpoint string
	e = tx.QueryRowContext(ctx, `SELECT checkpoint_id,observation FROM checkpoint_damage_diagnoses WHERE challenge_id=$1`, input.Probe.ChallengeID).Scan(&recordedCheckpoint, &recorded)
	if e == nil {
		var old hostruntime.CheckpointDamageObservation
		if recordedCheckpoint != r.ID || json.Unmarshal(recorded, &old) != nil || !sameCheckpointJSON(old, input) {
			return zero, false, ErrConflict
		}
		return confirmedRelease(old, true, tx.Commit())
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return zero, false, e
	}
	m, e := checkpointDiagnosisCurrent(ctx, tx, r)
	if e != nil {
		return zero, false, e
	}
	if r.State != "resuming" || r.RefusalObservation != nil || !sameCheckpointJSON(input.Probe.Resume, r.ResumeCommand.CheckpointResume) {
		return zero, false, ErrConflict
	}
	var raw []byte
	if e = tx.QueryRowContext(ctx, `SELECT probe FROM checkpoint_damage_probes WHERE checkpoint_id=$1 FOR UPDATE`, r.ID).Scan(&raw); errors.Is(e, sql.ErrNoRows) {
		return zero, false, ErrConflict
	} else if e != nil {
		return zero, false, e
	}
	var pending hostruntime.CheckpointDamageProbe
	if json.Unmarshal(raw, &pending) != nil || pending.SHA256() != input.Probe.SHA256() {
		return zero, false, ErrConflict
	}
	var now time.Time
	if e = tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
		return zero, false, e
	}
	now = now.UTC()
	if !input.Probe.ValidAt(now) || input.Diagnosis.ObservedAt.After(now.Add(5*time.Second)) {
		return zero, false, ErrConflict
	}
	if e = checkpointDamageDue(ctx, tx, r.ID, now, s.checkpointDamagePolicy()); e != nil {
		return zero, false, e
	}
	d := input.Diagnosis
	body, _ := json.Marshal(input)
	if _, e = tx.ExecContext(ctx, `INSERT INTO checkpoint_damage_diagnoses(challenge_id,checkpoint_id,machine_id,project_id,node_id,trigger,class,diagnosis_sha256,observation) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, input.Probe.ChallengeID, r.ID, m.ID, r.ProjectID, r.NodeID, d.Trigger, d.Class, d.SHA256(), string(body)); e != nil {
		return zero, false, e
	}
	return confirmedRelease(input, false, tx.Commit())
}

// CheckpointDamageRecord is one recorded diagnosis, as operators read it.
type CheckpointDamageRecord struct {
	ChallengeID     string                     `json:"challenge_id"`
	CheckpointID    string                     `json:"checkpoint_id"`
	NodeID          string                     `json:"node_id"`
	Trigger         string                     `json:"trigger"`
	Class           string                     `json:"class"`
	DiagnosisSHA256 string                     `json:"diagnosis_sha256"`
	Diagnosis       checkpoint.DamageDiagnosis `json:"diagnosis"`
	RecordedAt      time.Time                  `json:"recorded_at"`
}

// CheckpointDamageSummary is the per-checkpoint reading of its diagnoses
// under the configured policy: the latest class, the Q4e persistence of a
// read failure, the disk pair a cold restart could use, and the notice S2
// will show the tenant (Q1). It is evidence, not authority.
type CheckpointDamageSummary struct {
	JournalHold    bool                           `json:"journal_hold,omitempty"`
	CheckpointID   string                         `json:"checkpoint_id"`
	Diagnoses      int                            `json:"diagnoses"`
	LatestClass    string                         `json:"latest_class"`
	D5Persistent   bool                           `json:"d5_persistent"`
	RecoverySource string                         `json:"recovery_source,omitempty"`
	TenantNotice   *checkpoint.DamageTenantNotice `json:"tenant_notice,omitempty"`
}

// CheckpointDamageReport is the operator read of one machine's diagnoses.
type CheckpointDamageReport struct {
	CleanupHold *CheckpointCleanupHold    `json:"cleanup_hold,omitempty"`
	MachineID   string                    `json:"machine_id"`
	Policy      checkpoint.DamagePolicy   `json:"policy"`
	Checkpoints []CheckpointDamageSummary `json:"checkpoints"`
	Diagnoses   []CheckpointDamageRecord  `json:"diagnoses"`
	// Fences are the machine's damage fences (S2), with the Q7 quota
	// attribution of their holds.
	Fences []CheckpointDamageFenceSummary `json:"fences"`
}

// CheckpointDamageFenceSummary is the operator's view of one fence.
type CheckpointDamageFenceSummary struct {
	RetentionReasons    []string   `json:"retention_reasons,omitempty"`
	CheckpointID        string     `json:"checkpoint_id"`
	OperationID         string     `json:"operation_id"`
	ChallengeID         string     `json:"challenge_id"`
	Class               string     `json:"class"`
	Reason              string     `json:"reason"`
	DiskDataPreserved   bool       `json:"disk_data_preserved"`
	OperatorDisposal    bool       `json:"operator_disposal"`
	State               string     `json:"state"`
	QuotaAttribution    string     `json:"quota_attribution"`
	RequestedAt         time.Time  `json:"requested_at"`
	CompletedAt         *time.Time `json:"completed_at,omitempty"`
	DeletionOperationID string     `json:"deletion_operation_id,omitempty"`
	RecoveryOperationID string     `json:"recovery_operation_id,omitempty"`
}

// CheckpointDamageDiagnoses is the platform operator's read of the recorded
// damage diagnoses of one machine, newest first (at most
// checkpointDamageReadLimit). Only a platform administrator may read it:
// diagnoses carry object identities and errno classes that tenants never
// see (§4.3). It changes nothing.
func (s *Store) CheckpointDamageDiagnoses(ctx context.Context, actor, machine string) (CheckpointDamageReport, error) {
	return s.checkpointDamagePage(ctx, actor, machine, checkpointDamageReadLimit)
}

func (s *Store) checkpointDamagePage(ctx context.Context, actor, machine string, limit int) (CheckpointDamageReport, error) {
	var out CheckpointDamageReport
	if limit < 1 || limit > checkpointDamageReadLimit || !text(actor, 128) || !commandID.MatchString(machine) {
		return out, ErrInvalid
	}
	// Read diagnoses, applications and retained references in one snapshot.
	// admin() also takes a share lock on the administrator row.
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if e != nil {
		return CheckpointDamageReport{}, e
	}
	defer tx.Rollback()
	if e = admin(ctx, tx, actor); e != nil {
		return CheckpointDamageReport{}, e
	}
	if e = tx.QueryRowContext(ctx, `SELECT id FROM machines WHERE id=$1`, machine).Scan(&out.MachineID); errors.Is(e, sql.ErrNoRows) {
		return out, ErrUnauthorized
	} else if e != nil {
		return CheckpointDamageReport{}, e
	}
	out.CleanupHold, e = s.readCheckpointCleanupHold(ctx, tx, machine)
	if e != nil {
		return CheckpointDamageReport{}, e
	}
	// A machine-wide page may omit an older Q10 observation. Check the
	// whole history of each checkpoint shown. In v1 only journal damage
	// can produce a valid unclassified diagnosis (named foreign states
	// fail validation).
	rows, e := tx.QueryContext(ctx, `SELECT challenge_id,checkpoint_id,node_id,trigger,class,diagnosis_sha256,observation,recorded_at,
		EXISTS (SELECT 1 FROM checkpoint_damage_diagnoses h WHERE h.checkpoint_id=d.checkpoint_id AND h.class=$3)
		FROM checkpoint_damage_diagnoses d WHERE machine_id=$1 ORDER BY recorded_at DESC,challenge_id LIMIT $2`, machine, limit, checkpoint.DamageUnclassified)
	if e != nil {
		return CheckpointDamageReport{}, e
	}
	defer rows.Close()
	out.Diagnoses = []CheckpointDamageRecord{}
	byCheckpoint := map[string][]checkpoint.DamageDiagnosis{}
	journalHolds := map[string]bool{}
	var order []string
	for rows.Next() {
		var r CheckpointDamageRecord
		var raw []byte
		var journalHold bool
		if e = rows.Scan(&r.ChallengeID, &r.CheckpointID, &r.NodeID, &r.Trigger, &r.Class, &r.DiagnosisSHA256, &raw, &r.RecordedAt, &journalHold); e != nil {
			return CheckpointDamageReport{}, e
		}
		var o hostruntime.CheckpointDamageObservation
		if json.Unmarshal(raw, &o) != nil || !validDamageReport(o) || o.Probe.ChallengeID != r.ChallengeID || o.Probe.Trigger != r.Trigger ||
			o.Probe.Resume.Manifest.Source.MachineID != machine || o.Probe.Resume.Manifest.Source.NodeID != r.NodeID ||
			o.Diagnosis.Class != r.Class || o.Diagnosis.CheckpointID != r.CheckpointID || o.Diagnosis.SHA256() != r.DiagnosisSHA256 {
			return CheckpointDamageReport{}, ErrConflict
		}
		journalHolds[r.CheckpointID] = journalHold
		r.Diagnosis, r.RecordedAt = o.Diagnosis, r.RecordedAt.UTC()
		out.Diagnoses = append(out.Diagnoses, r)
		if _, ok := byCheckpoint[r.CheckpointID]; !ok {
			order = append(order, r.CheckpointID)
		}
		byCheckpoint[r.CheckpointID] = append(byCheckpoint[r.CheckpointID], o.Diagnosis)
	}
	if e = rows.Err(); e != nil {
		return CheckpointDamageReport{}, e
	}
	// Verify historical applications after closing the rows. A successful
	// startup says nothing about whether the process is still alive.
	type application struct {
		fence  CheckpointDamageFenceOperation
		digest string
	}
	applied := make(map[int]application)
	fences, e := tx.QueryContext(ctx, `SELECT `+checkpointDamageFenceColumns+`,requested_at,completed_at,
 COALESCE(recovery_sha256,''),COALESCE((SELECT o.status FROM operations o WHERE o.id=f.recovery_operation_id
 AND o.project_id=f.project_id AND o.action='machine.checkpoint.damage-recover'),'')
 FROM checkpoint_damage_fences f WHERE machine_id=$1 ORDER BY requested_at,checkpoint_id LIMIT $2`, machine, limit)
	if e != nil {
		return CheckpointDamageReport{}, e
	}
	out.Fences = []CheckpointDamageFenceSummary{}
	for fences.Next() {
		var f CheckpointDamageFenceSummary
		var completed sql.NullTime
		var digest, recoveryStatus string
		stored, err := scanCheckpointDamageFence(fences, &f.RequestedAt, &completed, &digest, &recoveryStatus)
		if err != nil {
			fences.Close()
			return CheckpointDamageReport{}, err
		}
		if completed.Valid != (stored.Result != nil) || (stored.recoveryOperation != "" && (!completed.Valid || stored.Deletion != "")) {
			fences.Close()
			return CheckpointDamageReport{}, ErrConflict
		}
		f.CheckpointID, f.OperationID = stored.CheckpointID, stored.OperationID
		f.ChallengeID, f.Class = stored.Command.Observation.Probe.ChallengeID, stored.Command.Observation.Diagnosis.Class
		f.Reason, f.DiskDataPreserved = stored.Notice.Reason, stored.Notice.DiskDataPreserved
		f.OperatorDisposal, f.DeletionOperationID = stored.OperatorDisposal, stored.Deletion
		f.RequestedAt = f.RequestedAt.UTC()
		f.State, f.QuotaAttribution = "fencing", "project"
		if completed.Valid {
			at := completed.Time.UTC()
			f.CompletedAt, f.State = &at, "fenced"
		}
		if stored.recoveryOperation != "" {
			f.State, f.RecoveryOperationID = "recovery_unverified", stored.recoveryOperation
			switch recoveryStatus {
			case "pending":
				f.State = "recovery_pending"
			case "succeeded":
				applied[len(out.Fences)] = application{fence: stored, digest: digest}
			}
		}
		if f.DeletionOperationID != "" {
			f.State, f.QuotaAttribution = "awaiting_operator_disposal", "platform"
		}
		out.Fences = append(out.Fences, f)
	}
	e = fences.Err()
	fences.Close()
	if e != nil {
		return CheckpointDamageReport{}, e
	}
	for index, target := range applied {
		if _, err := checkpointDamageHistory(ctx, tx, target.fence); err != nil {
			if errors.Is(err, ErrConflict) {
				continue
			}
			return CheckpointDamageReport{}, err
		}
		op := target.fence.recoveryOperation
		if err := verifyDamageApplication(ctx, tx, target.fence.Command.Resume().Manifest.Source.ProjectID, op, target.digest); err != nil {
			if errors.Is(err, ErrConflict) {
				continue
			}
			return CheckpointDamageReport{}, err
		}
		f := &out.Fences[index]
		f.State = "recovery_applied"
		f.RetentionReasons, e = damageRetentionReasons(ctx, tx, machine, f.CheckpointID, op)
		if e != nil {
			return CheckpointDamageReport{}, e
		}
	}
	policy := s.checkpointDamagePolicy()
	out.Policy = policy
	out.Checkpoints = []CheckpointDamageSummary{}
	for _, id := range order {
		diagnoses := byCheckpoint[id]
		latest := diagnoses[0] // rows are newest first
		summary := CheckpointDamageSummary{CheckpointID: id, Diagnoses: len(diagnoses), LatestClass: latest.Class, D5Persistent: checkpoint.DamageD5Persistent(diagnoses, policy), RecoverySource: checkpoint.DamageRecoverySource(latest)}
		if journalHolds[id] {
			summary.JournalHold = true
			summary.RecoverySource = ""
		} else if notice, ok := checkpoint.DamageTenantNoticeFor(latest); ok {
			summary.TenantNotice = &notice
		}
		out.Checkpoints = append(out.Checkpoints, summary)
	}
	if e = tx.Commit(); e != nil {
		return CheckpointDamageReport{}, e
	}
	return out, nil
}

// Call under the checkpoint row lock. A later diagnosis cannot restore
// ownership. Only read-only damage observations may bypass this check.
func checkpointJournalClear(ctx context.Context, tx *sql.Tx, id string) error {
	var held bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_damage_diagnoses WHERE checkpoint_id=$1 AND class=$2)`, id, checkpoint.DamageUnclassified).Scan(&held); err != nil {
		return err
	}
	if held {
		return ErrConflict
	}
	return nil
}
