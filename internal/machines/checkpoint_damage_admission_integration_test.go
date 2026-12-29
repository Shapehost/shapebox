//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestCheckpointDamageRecoveryAdmission(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	damageFenceCapable(t, ctx, db, current.NodeID, true)
	q, _, err := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	o := damageObservationFor(q)
	o.Diagnosis = damageDiagnosisKind(t, q.Resume.Manifest, q.Trigger, q.IssuedAt, "d4")
	bindCandidateJournal(t, ctx, db, &o.Diagnosis)
	if _, _, err = s.ObserveCheckpointDamage(ctx, cert, o); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.FenceCheckpointDamage(ctx, "operator", execProject, current.MachineID, "incident"); err != nil {
		t.Fatal(err)
	}
	_, receipt := completeDamageFence(t, s, ctx, cert, false)
	checkDamageCandidate(t, s, ctx, db, current, receipt, checkpoint.DamageSourceOwnerDisks)

	checkReservedDamageRecovery(t, s, db, ctx, cert, current, receipt, checkpoint.DamageSourceOwnerDisks)
}

func checkReservedDamageRecovery(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, current Command, receipt hostruntime.CheckpointDamageFenceResult, source string) {
	t.Helper()
	request := damageRecoveryRequest{MachineID: current.MachineID, FenceOperationID: receipt.Command.OperationID, Source: source, AcknowledgeProcessLoss: true}
	reserve := func(store *Store) (string, bool, error) {
		return store.reserveDamageRecovery(ctx, "operator", execProject, "recover", request)
	}
	stopped := false
	checkUsage := func(t *testing.T, pending bool) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		want := Quota{Machines: 1, DiskMiB: 768 + 1728}
		if pending {
			if !stopped {
				want.VCPUs, want.MemoryMiB = 1, 768
			}
			want.DiskMiB += 768
		}
		p, err := projectQuotaUsage(ctx, tx, execProject)
		if err != nil {
			t.Fatal(err)
		}
		n, err := usage(ctx, tx, "node_id", current.NodeID)
		if err != nil {
			t.Fatal(err)
		}
		platform, err := platformCheckpointDamageUsage(ctx, tx, "f.project_id=$1", execProject)
		if err != nil || platform != (Quota{}) {
			t.Fatal("unexpected platform transfer", platform, err)
		}
		fleet, err := usageWhere(ctx, tx, "TRUE")
		if err != nil || p != want || n != want || fleet != want {
			t.Fatal("recovery holds", p, n, fleet, want, err)
		}
	}
	checkUsage(t, false)
	if got, e := s.pendingDamageIDs(ctx, cert, ""); e != nil || len(got) != 0 {
		t.Fatal("delivered before admission", e)
	}
	reject := func(query, id string) {
		t.Helper()
		var pg interface{ SQLState() string }
		if _, err := db.ExecContext(ctx, query, id); !errors.As(err, &pg) || pg.SQLState() != "23514" {
			t.Fatal("missing recovery guard", query, err)
		}
	}
	reject(`UPDATE checkpoint_damage_fences SET recovery_source_disk_mib=768 WHERE operation_id=$1`, request.FenceOperationID)
	reject(`UPDATE checkpoint_damage_fences SET recovery_authorized_at=clock_timestamp() WHERE operation_id=$1`, request.FenceOperationID)
	lost := source == checkpoint.DamageSourceOwnerDisks
	faults := []bool{false}
	if lost {
		faults = append(faults, true, true)
	}
	for _, commit := range faults {
		if id, replay, e := reserve(unconfirmedRelease(t, ctx, s, commit)); !errors.Is(e, errReleaseCommit) || id != "" || replay {
			t.Fatal("unconfirmed admission", id, replay, e)
		}
		checkUsage(t, commit)
	}
	op, replay, err := reserve(s)
	if err != nil || replay != lost || !commandID.MatchString(op) {
		t.Fatal("confirmed admission", op, replay, err)
	}
	if again, replayed, e := reserve(s); e != nil || !replayed || again != op {
		t.Fatal("replay changed", e)
	}
	if _, _, e := s.reserveDamageRecovery(ctx, "viewer", execProject, "recover", request); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("replay without role", e)
	}
	other := request
	other.FenceOperationID = current.OperationID
	if _, _, e := s.reserveDamageRecovery(ctx, "operator", execProject, "recover", other); !errors.Is(e, ErrConflict) {
		t.Fatal("changed request", e)
	}
	if _, _, e := s.reserveDamageRecovery(ctx, "operator", execProject, "second", request); !errors.Is(e, ErrConflict) {
		t.Fatal("second admission", e)
	}
	if _, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "delete"); !errors.Is(e, ErrConflict) {
		t.Fatal("delete during recovery", e)
	}
	if next, e := s.NextCommand(ctx, cert); e != nil || next != nil {
		t.Fatal("generic dispatch", e)
	}
	list, e := s.List(ctx, "operator", execProject)
	if e != nil || len(list) != 1 || list[0].CurrentOperationID != current.OperationID || list[0].LifecycleOperationID != op || list[0].CheckpointDamage == nil || list[0].CheckpointDamage.DeleteAvailable || list[0].CheckpointDamage.State != "recovery_pending" {
		t.Fatal("pending state", e)
	}
	if ref, e := s.NextDamageStartup(ctx, cert, ""); e != nil || ref != nil {
		t.Fatal("unissued startup visible", e)
	}
	if ref, e := s.NextDamageStartup(ctx, nil, ""); !errors.Is(e, ErrUnauthorized) || ref != nil {
		t.Fatal("anonymous startup", e)
	}
	if ids, e := s.pendingDamageIDs(ctx, cert, ""); e != nil || len(ids) != 1 || ids[0] != op {
		t.Fatal("pending page", e)
	}
	if ids, e := s.pendingDamageIDs(ctx, cert, op); e != nil || len(ids) != 0 {
		t.Fatal("cursor repeated operation", e)
	}
	if ids, e := s.pendingDamageIDs(ctx, nil, ""); !errors.Is(e, ErrUnauthorized) || ids != nil {
		t.Fatal("anonymous discovery", e)
	}
	if ids, e := s.pendingDamageIDs(ctx, cert, "invalid"); !errors.Is(e, ErrInvalid) || ids != nil {
		t.Fatal("invalid cursor", e)
	}
	if got, e := s.loadDamageRecovery(ctx, cert, current.OperationID); !errors.Is(e, ErrUnauthorized) || got != nil {
		t.Fatal("other operation", e)
	}
	if got, e := s.loadDamageRecovery(ctx, nil, op); !errors.Is(e, ErrUnauthorized) || got != nil {
		t.Fatal("anonymous delivery", e)
	}
	for _, committed := range []bool{false, true} {
		if got, e := unconfirmedRelease(t, ctx, s, committed).loadDamageRecovery(ctx, cert, op); !errors.Is(e, errReleaseCommit) || got != nil {
			t.Fatal("unconfirmed delivery", e)
		}
	}
	setCapability := func(value string) {
		t.Helper()
		if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities||jsonb_build_object($2::text,$3::jsonb) WHERE id=$1`, current.NodeID, CheckpointDamageRecoveryCapability, value); e != nil {
			t.Fatal(e)
		}
	}
	for _, value := range []string{"null", "true", `"1"`, "2"} {
		setCapability(value)
		if got, e := s.loadDamageRecovery(ctx, cert, op); !errors.Is(e, ErrNoCapacity) || got != nil {
			t.Fatal("unsupported recovery", value, e)
		}
	}
	if again, replayed, e := reserve(s); e != nil || !replayed || again != op {
		t.Fatal("lost capability changed replay", e)
	}
	setCapability("1")
	var original int64
	if err = db.QueryRowContext(ctx, `SELECT disk_mib FROM node_capacities WHERE node_id=$1`, current.NodeID).Scan(&original); err != nil {
		t.Fatal(err)
	}
	setDisk := func(amount int64) {
		t.Helper()
		if _, e := db.ExecContext(ctx, `UPDATE node_capacities SET disk_mib=$2 WHERE node_id=$1`, current.NodeID, amount); e != nil {
			t.Fatal(e)
		}
	}
	const charged = 768 + 1728 + 768
	setDisk(charged - 1)
	if got, e := s.loadDamageRecovery(ctx, cert, op); !errors.Is(e, ErrNoCapacity) || got != nil {
		t.Fatal("overcommitted recovery", e)
	}
	setDisk(charged)
	var digest string
	for range 2 {
		got, e := s.loadDamageRecovery(ctx, cert, op)
		if e != nil || got == nil || !got.validFor(current) || got.Machine.OperationID != op || got.Recovery.Candidate.Source != source || got.Recovery.Candidate.FenceSHA256 != receipt.SHA256() {
			t.Fatal("dedicated delivery", e)
		}
		if digest != "" && got.Recovery.SHA256() != digest {
			t.Fatal("regenerated delivery")
		}
		digest = got.Recovery.SHA256()
	}
	setDisk(original)
	delivered, e := s.loadDamageRecovery(ctx, cert, op)
	if e != nil || delivered == nil {
		t.Fatal("preparation", e)
	}
	if next, e := s.NextDamageRecovery(ctx, cert, ""); e != nil || next == nil || next.OperationID != op || next.Command == nil || next.Command.SHA256() != digest {
		t.Fatal("command delivery", e)
	}
	if next, e := s.NextDamageRecovery(ctx, cert, op); e != nil || next != nil {
		t.Fatal("delivery cursor", e)
	}
	if grant, e := s.AuthorizeDamageRecovery(ctx, cert, strings.Repeat("0", 32), op, digest, "boot:"+strings.Repeat("a", 32)); !errors.Is(e, ErrUnauthorized) || grant != (executiongrant.Grant{}) {
		t.Fatal("unknown checkpoint", e)
	}
	refuse := func(store *Store, leaf *x509.Certificate, id, hash string, want error) {
		t.Helper()
		g, e := store.AuthorizeDamageRecovery(ctx, leaf, receipt.Command.Resume().Manifest.CheckpointID, id, hash, "boot:"+strings.Repeat("a", 32))
		if !errors.Is(e, want) || g != (executiongrant.Grant{}) {
			t.Fatal("unexpected recovery authority", e)
		}
	}
	unsigned := *s
	unsigned.signer = nil
	refuse(&unsigned, cert, op, digest, ErrNoCapacity)
	refuse(s, nil, op, digest, ErrUnauthorized)
	refuse(s, cert, current.OperationID, digest, ErrUnauthorized)
	refuse(s, cert, op, "bad", ErrInvalid)
	refuse(s, cert, op, delivered.Recovery.MachineCommandSHA256, ErrConflict)
	refuse(s, cert, op, receipt.SHA256(), ErrConflict)
	setCapability("null")
	refuse(s, cert, op, digest, ErrNoCapacity)
	setCapability("1")
	setDisk(charged - 1)
	refuse(s, cert, op, digest, ErrNoCapacity)
	setDisk(original)
	readFirst := func() sql.NullTime {
		t.Helper()
		var first sql.NullTime
		if err := db.QueryRowContext(ctx, `SELECT recovery_authorized_at FROM checkpoint_damage_fences WHERE recovery_operation_id=$1 AND recovery_sha256=$2`, op, digest).Scan(&first); err != nil {
			t.Fatal(err)
		}
		return first
	}
	if readFirst().Valid {
		t.Fatal("refusal recorded as authorization")
	}
	// Use a complete receipt so the JSON checks alone would allow this update.
	unissued := damageStartupReport(t, current, delivered.Recovery, delivered.Recovery.Candidate.IssuedAt)
	if replay, e := s.RecordDamageStartup(ctx, cert, unissued); !errors.Is(e, ErrConflict) || replay {
		t.Fatal("unissued result", e)
	}
	rawResult, e := json.Marshal(unissued)
	if e != nil {
		t.Fatal(e)
	}
	var guard interface{ SQLState() string }
	if _, e = db.ExecContext(ctx, `UPDATE checkpoint_damage_fences SET recovery_authorized_at=$2,recovery_recorded_at=clock_timestamp(),recovery_result=$3::jsonb WHERE recovery_operation_id=$1`, op, unissued.Status.StartedAt, string(rawResult)); !errors.As(e, &guard) || guard.SQLState() != "23514" || !strings.Contains(e.Error(), "checkpoint damage fence records are immutable") {
		t.Fatal("combined authorization and receipt", e)
	}
	reject(`UPDATE checkpoint_damage_fences SET recovery_authorized_at=clock_timestamp()+interval '1 day' WHERE recovery_operation_id=$1`, op)
	reject(`UPDATE checkpoint_damage_fences SET recovery_authorized_at='-infinity' WHERE recovery_operation_id=$1`, op)
	refuse(unconfirmedRelease(t, ctx, s, false), cert, op, digest, errReleaseCommit)
	if readFirst().Valid {
		t.Fatal("authorization survived rollback")
	}
	var first sql.NullTime
	if lost {
		refuse(unconfirmedRelease(t, ctx, s, true), cert, op, digest, errReleaseCommit)
		first = readFirst()
		if !first.Valid || first.Time.Before(delivered.Recovery.Candidate.IssuedAt) {
			t.Fatal("lost commit did not record first authorization")
		}
	}
	// Model freshness expiring between the earlier candidate check and
	// signing without relying on sleeps or the wall clock in the runner.
	func() {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		locked, err := lockedDamageRecovery(ctx, tx, cert, op)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 day' WHERE id=$1`, current.NodeID); err != nil {
			t.Fatal(err)
		}
		if at, e := damageGrantTime(ctx, tx, cert, locked); !errors.Is(e, ErrNoCapacity) || !at.IsZero() {
			t.Fatal("stale after operation lock", e)
		}
	}()
	g, e := s.AuthorizeDamageRecovery(ctx, cert, receipt.Command.Resume().Manifest.CheckpointID, op, digest, "boot:"+strings.Repeat("a", 32))
	if e != nil || g.Payload.DamageChallenge != "boot:"+strings.Repeat("a", 32) || g.Payload.ExpiresAt.Sub(g.Payload.IssuedAt) != 30*time.Second || delivered.Recovery.VerifyGrant(s.signer.PublicKey(), current.NodeID, current.NodeGeneration, g, time.Now().UTC()) != nil {
		t.Fatal("dedicated grant", e)
	}
	if ref, e := s.NextDamageStartup(ctx, cert, ""); e != nil || ref == nil || ref.OperationID != op || ref.CommandSHA256 != digest {
		t.Fatal("missing startup lookup", e)
	}
	if ref, e := s.NextDamageStartup(ctx, cert, op); e != nil || ref != nil {
		t.Fatal("startup cursor repeated", e)
	}
	if ref, e := unconfirmedRelease(t, ctx, s, true).NextDamageStartup(ctx, cert, ""); !errors.Is(e, errReleaseCommit) || ref != nil {
		t.Fatal("uncertain startup lookup", e)
	}

	recorded := readFirst()
	if !recorded.Valid || recorded.Time.After(g.Payload.IssuedAt) || lost && !recorded.Time.Equal(first.Time) || !lost && !recorded.Time.Equal(g.Payload.IssuedAt) {
		t.Fatal("first authorization changed")
	}
	reject(`UPDATE checkpoint_damage_fences SET recovery_authorized_at=NULL WHERE recovery_operation_id=$1`, op)
	reject(`UPDATE checkpoint_damage_fences SET recovery_authorized_at=recovery_authorized_at+interval '1 microsecond' WHERE recovery_operation_id=$1`, op)
	if _, err = s.AuthorizeDamageRecovery(ctx, cert, receipt.Command.Resume().Manifest.CheckpointID, op, digest, "boot:"+strings.Repeat("a", 32)); err != nil || !readFirst().Time.Equal(recorded.Time) {
		t.Fatal("retry changed authorization", err)
	}
	if executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), g, executiongrant.CheckpointColdRecoveryScope, digest, current.NodeID, current.NodeGeneration, op, time.Now().UTC()) == nil {
		t.Fatal("grant accepted for abort recovery")
	}
	var events, audits, owners int
	var public string
	err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM outbox_events WHERE operation_id=o.id AND event_type='operation.requested'),
(SELECT count(*) FROM audit_events WHERE operation_id=o.id AND action='checkpoint.cold_recover'),
(SELECT count(*) FROM machine_incarnations WHERE operation_id=o.id),
o.desired_state::text||(SELECT payload::text FROM outbox_events WHERE operation_id=o.id AND event_type='operation.requested')
FROM operations o WHERE id=$1 AND status='pending'`, op).Scan(&events, &audits, &owners, &public)
	if err != nil || events != 1 || audits != 1 || owners != 0 || strings.Contains(public, "inode") || strings.Contains(public, receipt.SHA256()) {
		t.Fatal("admission evidence", events, audits, owners, err)
	}
	var pg interface{ SQLState() string }
	if _, err = db.ExecContext(ctx, `UPDATE checkpoint_damage_fences SET recovery_sha256=repeat('0',64) WHERE recovery_operation_id=$1`, op); !errors.As(err, &pg) || pg.SQLState() != "23514" {
		t.Fatal("mutable recovery", err)
	}
	reject(`UPDATE checkpoint_damage_fences SET deletion_operation_id=operation_id,deletion_requested_at=clock_timestamp() WHERE recovery_operation_id=$1`, op)
	reject(`INSERT INTO checkpoint_damage_fences SELECT * FROM checkpoint_damage_fences WHERE recovery_operation_id=$1`, op)
	checkDamageStartupLineage(t, db, ctx, current, delivered.Recovery, false)
	checkDamageStartupStorage(t, s, db, ctx, cert, current, delivered.Recovery, g.Payload.IssuedAt, lost, reject)
	if ref, e := s.NextDamageStartup(ctx, cert, ""); e != nil || ref != nil {
		t.Fatal("stored startup visible", e)
	}
	checkDamageStartupLineage(t, db, ctx, current, delivered.Recovery, true)
	refuse(s, cert, op, digest, ErrUnauthorized)
	if ids, e := s.pendingDamageIDs(ctx, cert, ""); e != nil || len(ids) != 0 {
		t.Fatal("redelivered startup", e)
	}
	if got, e := s.loadDamageRecovery(ctx, cert, op); !errors.Is(e, ErrUnauthorized) || got != nil {
		t.Fatal("prepared after startup", e)
	}
	checkUsage(t, true)
	startup := damageStartupReport(t, current, delivered.Recovery, g.Payload.IssuedAt)
	if got, e := s.LookupDamageStartup(ctx, cert, startup.Status.OperationID, startup.SHA256()); !errors.Is(e, ErrConflict) || got != (DamageStartupReceipt{}) {
		t.Fatal("unapplied startup receipt", e)
	}
	checkHistory := func(t *testing.T, want string) {
		t.Helper()
		report, err := s.CheckpointDamageDiagnoses(ctx, "admin", current.MachineID)
		if err != nil || len(report.Fences) != 1 || report.Fences[0].State != want || report.Fences[0].RecoveryOperationID != op || report.Fences[0].QuotaAttribution != "project" {
			t.Fatal("wrong recovery history", want, err)
		}
		reasons := report.Fences[0].RetentionReasons
		if want == "recovery_applied" {
			if !slices.Contains(reasons, "resume_receipt_missing") || slices.Contains(reasons, "stop_unconfirmed") == stopped {
				t.Fatal("unexpected recovery holds", reasons)
			}
		} else if len(reasons) != 0 {
			t.Fatal("unverified hold claims", reasons)
		}
	}
	checkHistory(t, "recovery_pending")
	t.Run("apply_startup", func(t *testing.T) {
		checkDamageApplication(t, s, db, ctx, current, delivered.Recovery, g.Payload.IssuedAt, lost)
		checkHistory(t, "recovery_applied")
		t.Run("assignment_drift", func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			exec := func(q string) {
				t.Helper()
				if _, err := tx.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			// Change one field at a time in a private copy of the current
			// assignment while preserving the original operation and fence.
			exec("CREATE TEMP TABLE machines ON COMMIT DROP AS SELECT * FROM machines")
			id := receipt.Command.Resume().Manifest.CheckpointID
			for _, change := range []string{
				"assignment_id=md5(assignment_id)",
				"assignment_epoch=assignment_epoch+1",
				"generation=generation+1",
				"node_generation_sha256=md5(node_generation_sha256)||md5(node_generation_sha256)",
			} {
				exec("SAVEPOINT drift")
				exec("UPDATE machines SET " + change)
				got, err := damageRetentionReasons(ctx, tx, current.MachineID, id, op)
				if err != nil || !slices.Equal(got, []string{"owner_changed"}) {
					t.Fatal(change, got, err)
				}
				exec("ROLLBACK TO drift")
				exec("RELEASE drift")
			}
			got, err := damageRetentionReasons(ctx, tx, current.MachineID, id, op)
			if err != nil || !slices.Contains(got, "stop_unconfirmed") {
				t.Fatal("original recovery assignment", got, err)
			}
		})
		ack, e := s.LookupDamageStartup(ctx, cert, startup.Status.OperationID, startup.SHA256())
		if e != nil || ack.ResultSHA256 != startup.SHA256() || !ack.Observation.Applied || ack.Observation.ReportKey != op {
			t.Fatal("startup receipt", e)
		}
		altered := startup
		altered.Runtime.PID++
		if got, e := s.LookupDamageStartup(ctx, cert, altered.Status.OperationID, altered.SHA256()); !errors.Is(e, ErrConflict) || got != (DamageStartupReceipt{}) {
			t.Fatal("other runtime", e)
		}
		if got, e := unconfirmedRelease(t, ctx, s, true).LookupDamageStartup(ctx, cert, startup.Status.OperationID, startup.SHA256()); !errors.Is(e, errReleaseCommit) || got != (DamageStartupReceipt{}) {
			t.Fatal("uncertain startup receipt", e)
		}
		t.Run("stop", func(t *testing.T) {
			c := delivered.Recovery
			running := damageStartupReport(t, current, c, g.Payload.IssuedAt).Status
			if d, e := s.Desired(ctx, cert, op, digest); e != nil || d.DesiredState != "running" {
				t.Fatal("running", e)
			}
			if _, e := s.Desired(ctx, cert, op, c.MachineCommandSHA256); !errors.Is(e, ErrConflict) {
				t.Fatal("preimage", e)
			}
			now := time.Now().UTC()
			observe := func(k string, status hostruntime.PersistentStatus, at time.Time) error {
				r, _, err := s.ObserveRuntime(ctx, cert, RuntimeObservation{ReportKey: strings.Repeat(k, 32), OperationID: op, CommandSHA256: digest, ObservedAt: at, Status: status})
				if err == nil && !r.Applied {
					t.Fatal("not applied")
				}
				return err
			}
			if e := observe("7", running, now); e != nil {
				t.Fatal("running report", e)
			}
			req, again, e := s.Stop(ctx, "operator", execProject, current.MachineID, "stop-damage")
			if e != nil || again || req.CommandSHA256 != digest || req.CreateOperationID != op {
				t.Fatal("stop request", e)
			}
			if d, e := s.Desired(ctx, cert, op, digest); e != nil || d.DesiredState != "stopped" || d.StopOperationID != req.OperationID {
				t.Fatal("desired stop", e)
			}
			if ids, err := s.LifecyclePriority(ctx, cert, ""); err != nil || slices.Contains(ids, op) {
				t.Fatal("ordinary queue included recovery owner", ids, err)
			}
			if _, e := s.AuthorizeStop(ctx, cert, op, c.MachineCommandSHA256); !errors.Is(e, ErrConflict) {
				t.Fatal("wrong stop digest", e)
			}
			if a, e := s.AuthorizeStop(ctx, cert, op, digest); e != nil || a.StopOperationID != req.OperationID {
				t.Fatal("authority", e)
			}
			end := time.Now().UTC()
			status := running
			status.State = "stopped"
			status.StoppedAt = &end
			status.Evidence.CleanupVerified = true
			rejectStop := func(b hostruntime.PersistentStatus) {
				t.Helper()
				if b.GuestBootID != "" {
					b.Shutdown = &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: req.OperationID, StartOperationID: op, StartCommandSHA256: digest, GuestBootID: b.GuestBootID, ProcessExited: true, Forced: true, Outcome: "forced_termination"}
				}
				if !b.ValidObservation() {
					t.Fatal("invalid control")
				}
				if _, _, e := s.ObserveRuntime(ctx, cert, RuntimeObservation{ReportKey: req.OperationID, OperationID: op, CommandSHA256: digest, ObservedAt: *b.StoppedAt, Status: b}); !errors.Is(e, ErrConflict) {
					t.Fatal("accepted inconsistent stop", e)
				}
			}
			bad := status
			early := now.Add(-time.Nanosecond)
			bad.StoppedAt = &early
			rejectStop(bad)
			bad = status
			bad.GuestBootID = ""
			bad.Evidence = hostruntime.Evidence{CleanupVerified: true}
			rejectStop(bad)
			bad = status
			bad.Evidence.RuntimeUID++
			rejectStop(bad)
			bad = status
			bad.GuestBootID = "31234567-89ab-cdef-0123-456789abcdee"
			bad.Evidence.GuestBootID = bad.GuestBootID
			rejectStop(bad)
			report := RuntimeObservation{ReportKey: req.OperationID, OperationID: op, CommandSHA256: digest, ObservedAt: end, Status: status}
			collision := report
			collision.Status = running
			if _, _, e := s.ObserveRuntime(ctx, cert, collision); !errors.Is(e, ErrConflict) {
				t.Fatal("running observation consumed stop key", e)
			}
			if _, _, e := s.ObserveRuntime(ctx, cert, report); !errors.Is(e, ErrConflict) {
				t.Fatal("missing recovery shutdown proof accepted", e)
			}
			status.Shutdown = &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: req.OperationID, StartOperationID: op, StartCommandSHA256: digest, GuestBootID: status.GuestBootID, ProcessExited: true, Forced: true, Outcome: "forced_termination"}
			report.Status = status
			if e := observe("8", status, end); !errors.Is(e, ErrConflict) {
				t.Fatal("wrong stop key accepted", e)
			}
			shifted := report
			shifted.ObservedAt = end.In(time.FixedZone("other", 3600))
			if _, _, e := s.ObserveRuntime(ctx, cert, shifted); !errors.Is(e, ErrConflict) {
				t.Fatal("different stop timestamp encoding accepted", e)
			}
			late := report
			late.ObservedAt = end.Add(time.Nanosecond)
			if _, _, e := s.ObserveRuntime(ctx, cert, late); !errors.Is(e, ErrConflict) {
				t.Fatal("changed stop time accepted", e)
			}
			if _, _, e := unconfirmedRelease(t, ctx, s, true).ObserveRuntime(ctx, cert, report); !errors.Is(e, errReleaseCommit) {
				t.Fatal("lost observation", e)
			}
			replayReport := func() {
				t.Helper()
				a, replayed, e := s.ObserveRuntime(ctx, cert, report)
				if e != nil || !replayed || !a.Applied || !a.ReservationsHeld || a.ReportKey != req.OperationID || a.ObservedState != "stopped" {
					t.Fatal("observation replay", e)
				}
			}
			replayReport()
			extra := report
			proof := *status.Shutdown
			extra.ReportKey = strings.Repeat("8", 32)
			proof.StopOperationID = extra.ReportKey
			extra.Status.Shutdown = &proof
			if _, _, e := s.ObserveRuntime(ctx, cert, extra); !errors.Is(e, ErrConflict) {
				t.Fatal("second stop report accepted", e)
			}
			changed := report
			changed.ObservedAt = end.Add(time.Nanosecond)
			if _, _, e := s.ObserveRuntime(ctx, cert, changed); !errors.Is(e, ErrConflict) {
				t.Fatal("changed stop report", e)
			}
			checkUsage(t, true)
			result := StopResult{StopOperationID: req.OperationID, CommandSHA256: digest, Status: status}
			// A corrupted observation digest must roll back both transitions and the compute release.
			var original []byte
			if err := db.QueryRowContext(ctx, `SELECT request_sha256 FROM machine_runtime_observations WHERE operation_id=$1 AND report_key=$2`, op, req.OperationID).Scan(&original); err != nil {
				t.Fatal(err)
			}
			setDigest := func(key string, hash []byte) {
				t.Helper()
				if _, err := db.ExecContext(ctx, `UPDATE machine_runtime_observations SET request_sha256=$3 WHERE operation_id=$1 AND report_key=$2`, op, key, hash); err != nil {
					t.Fatal(err)
				}
			}
			setDigest(req.OperationID, make([]byte, 32))
			if _, _, e := s.CompleteStop(ctx, cert, result); !errors.Is(e, ErrConflict) {
				t.Fatal("corrupt report digest accepted", e)
			}
			checkUsage(t, true)
			setDigest(req.OperationID, original)
			adjustCheckpoint := func(delta int) {
				t.Helper()
				var held int64
				if err := db.QueryRowContext(ctx, `UPDATE machine_checkpoint_reservations SET disk_mib=disk_mib+$2 WHERE checkpoint_id=$1 RETURNING disk_mib`, receipt.Command.Resume().Manifest.CheckpointID, delta).Scan(&held); err != nil {
					t.Fatal(err)
				}
			}
			adjustCheckpoint(-1)
			if _, _, e := s.CompleteStop(ctx, cert, result); !errors.Is(e, ErrConflict) {
				t.Fatal("short checkpoint reservation accepted", e)
			}
			adjustCheckpoint(1)
			checkUsage(t, true)
			if _, _, e := unconfirmedRelease(t, ctx, s, true).CompleteStop(ctx, cert, result); !errors.Is(e, errReleaseCommit) {
				t.Fatal("lost completion", e)
			}
			replayReport()
			if r, replay, e := s.CompleteStop(ctx, cert, result); e != nil || !replay || !r.ComputeReleased || !r.ReservationsHeld {
				t.Fatal("completion replay", e)
			}
			stopped = true
			checkHistory(t, "recovery_applied")
			reopened := NewStoreWithSigner(db, s.signer)
			renew := func(want bool) {
				t.Helper()
				grant, err := reopened.AuthorizeStop(ctx, cert, op, digest)
				if want {
					if err != nil || grant.StopOperationID != req.OperationID || grant.Grant.Signature == "" {
						t.Fatal("missing renewed stop grant", err)
					}
				} else if !errors.Is(err, ErrConflict) || grant.StopOperationID != "" || grant.Grant.Signature != "" {
					t.Fatal("renewed stop without retained proof", err)
				}
			}
			renew(true)
			adjustCheckpoint(-1)
			renew(false)
			adjustCheckpoint(1)
			setDigest(req.OperationID, make([]byte, 32))
			renew(false)
			if _, replay, err := reopened.CompleteStop(ctx, cert, result); err != nil || !replay {
				t.Fatal("lost historical completion", err)
			}
			setDigest(req.OperationID, original)
			var startupHash []byte
			if err := db.QueryRowContext(ctx, `SELECT request_sha256 FROM machine_runtime_observations WHERE operation_id=$1 AND report_key=$1`, op).Scan(&startupHash); err != nil {
				t.Fatal(err)
			}
			setDigest(op, make([]byte, 32))
			checkHistory(t, "recovery_unverified")
			renew(false)
			setDigest(op, startupHash)
			checkHistory(t, "recovery_applied")
			renew(true)
			checkUsage(t, true)
			if got, e := s.LookupDamageStartup(ctx, cert, startup.Status.OperationID, startup.SHA256()); e != nil || got != ack {
				t.Fatal("changed startup receipt", e)
			}
			if replay, e := s.reconcileDamageStartup(ctx, execProject, op, digest); e != nil || !replay {
				t.Fatal("historical startup", e)
			}
			if d, e := s.Desired(ctx, cert, op, digest); e != nil || d.DesiredState != "stopped" {
				t.Fatal("reopened", e)
			}
			if r, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "delete-stopped"); e == nil || r.CleanupCommand != nil {
				t.Fatal("unexpected cleanup", e)
			}
		})
	})
	checkUsage(t, true)
	counts, err := s.ObservabilitySnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, h := range counts.Holds {
		if h.Kind == "cold_source" {
			seen = h.Count == 1 && h.DiskMiB == 768
		}
	}
	if !seen {
		t.Fatal("missing recovery hold")
	}
	_, err = enrollment.NewStore(db, nil).RevokeNode(ctx, "admin", current.NodeID, enrollment.RevokeRequest{})
	var refused *enrollment.CheckpointHoldsError
	if !errors.As(err, &refused) {
		t.Fatal("revoke with active holds", err)
	}
	for _, h := range refused.Holds {
		if h.Kind == "cold_source" && h.Count == 1 && h.DiskMiB == 768 {
			return
		}
	}
	t.Fatal("revoke missed recovery hold")
}

func damageStartupReport(t *testing.T, current Command, c hostruntime.CheckpointDamageRecoveryCommand, at time.Time) hostruntime.CheckpointDamageRecoveryResult {
	t.Helper()
	op, h := c.Candidate.Identity.OperationID, c.SHA256()
	m := c.Candidate.Fence.Command.Resume().Manifest
	status := runtimeReport(current, "running", true).Status
	status.OperationID, status.CommandSHA256, status.StartedAt = op, h, at
	status.RuntimeProfile, status.RuntimeProfileSHA256 = &m.Resources, m.Resources.SHA256()
	status.Evidence.RuntimeUID = 65537
	status.GuestBootID = "21234567-89ab-cdef-0123-456789abcdee"
	status.Evidence.GuestBootID = status.GuestBootID
	r := hostruntime.CheckpointDamageRecoveryResult{Version: 1, Command: c, Status: status, CurrentCompatibility: m.Compatibility, CompletedAt: at, ProcessStateLost: true,
		Runtime: checkpoint.RuntimeIdentity{OperationID: op, CommandSHA256: h, HostBootID: m.Compatibility.HostBootID, PID: 303, StartTicks: 3, CgroupDevice: 1, CgroupInode: 3}}
	if !r.ValidFor(c) {
		t.Fatal("startup fixture")
	}
	return r
}

func checkDamageStartupStorage(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, current Command, c hostruntime.CheckpointDamageRecoveryCommand, at time.Time, lost bool, reject func(string, string)) {
	t.Helper()
	op := c.Candidate.Identity.OperationID
	r := damageStartupReport(t, current, c, at)
	expect := func(store *Store, leaf *x509.Certificate, result hostruntime.CheckpointDamageRecoveryResult, wantReplay bool, want error) {
		t.Helper()
		replay, err := store.RecordDamageStartup(ctx, leaf, result)
		if replay != wantReplay || !errors.Is(err, want) {
			t.Fatal("startup receipt", replay, err, wantReplay, want)
		}
	}
	expect(s, nil, r, false, ErrUnauthorized)
	bad := r
	bad.ProcessStateLost = false
	expect(s, cert, bad, false, ErrInvalid)
	bad = r
	bad.CompletedAt = at.Add(time.Hour)
	expect(s, cert, bad, false, ErrConflict)
	reject(`UPDATE checkpoint_damage_fences SET recovery_result='{}'::jsonb,recovery_recorded_at=clock_timestamp() WHERE recovery_operation_id=$1`, op)
	reject(`UPDATE checkpoint_damage_fences SET recovery_recorded_at=clock_timestamp() WHERE recovery_operation_id=$1`, op)
	expect(unconfirmedRelease(t, ctx, s, false), cert, r, false, errReleaseCommit)
	read := func() sql.NullTime {
		t.Helper()
		var recorded sql.NullTime
		if err := db.QueryRowContext(ctx, `SELECT recovery_recorded_at FROM checkpoint_damage_fences WHERE recovery_operation_id=$1`, op).Scan(&recorded); err != nil {
			t.Fatal(err)
		}
		return recorded
	}
	if read().Valid {
		t.Fatal("rolled back startup persisted")
	}
	if lost {
		expect(unconfirmedRelease(t, ctx, s, true), cert, r, false, errReleaseCommit)
	} else {
		expect(s, cert, r, false, nil)
	}
	first := read()
	if !first.Valid || first.Time.Before(at) {
		t.Fatal("startup time")
	}
	expect(s, cert, r, true, nil)
	expect(s, nil, r, false, ErrUnauthorized)
	bad = r
	bad.Runtime.PID++
	expect(s, cert, bad, false, ErrConflict)
	reject(`UPDATE checkpoint_damage_fences SET recovery_result=NULL,recovery_recorded_at=NULL WHERE recovery_operation_id=$1`, op)
	reject(`UPDATE checkpoint_damage_fences SET recovery_result=jsonb_set(recovery_result,'{runtime,pid}','304') WHERE recovery_operation_id=$1`, op)
	reject(`UPDATE checkpoint_damage_fences SET recovery_recorded_at=recovery_recorded_at+interval '1 microsecond' WHERE recovery_operation_id=$1`, op)
	if !read().Time.Equal(first.Time) {
		t.Fatal("receipt replay moved time")
	}
}

func checkDamageStartupLineage(t *testing.T, db *sql.DB, parent context.Context, current Command, c hostruntime.CheckpointDamageRecoveryCommand, stored bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	op := c.Candidate.Identity.OperationID
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	v, err := lockDamageStartupLineage(ctx, tx, execProject, op)
	if !stored {
		if !errors.Is(err, ErrConflict) || v.source.ID != "" {
			t.Fatal("lineage before receipt", err)
		}
		return
	}
	if err != nil || v.source.CurrentOperationID != current.OperationID || !v.successor.validFor(current) ||
		v.successor.Machine.Valid() || !v.result.ValidFor(c) || v.result.Status.CommandSHA256 != c.SHA256() {
		t.Fatal("startup lineage", err)
	}
	for _, row := range []struct{ query, id string }{
		{`SELECT 1 FROM machines WHERE id=$1 FOR NO KEY UPDATE NOWAIT`, current.MachineID},
		{`SELECT 1 FROM operations WHERE id=$1 FOR NO KEY UPDATE NOWAIT`, op},
		{`SELECT 1 FROM checkpoint_damage_fences WHERE recovery_operation_id=$1 FOR NO KEY UPDATE NOWAIT`, op},
		{`SELECT 1 FROM machine_reservations WHERE machine_id=$1 FOR NO KEY UPDATE NOWAIT`, current.MachineID},
		{`SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 FOR NO KEY UPDATE NOWAIT`, c.Candidate.Fence.Command.Resume().Manifest.CheckpointID},
	} {
		var n int
		var state interface{ SQLState() string }
		e := db.QueryRowContext(ctx, row.query, row.id).Scan(&n)
		if !errors.As(e, &state) || state.SQLState() != "55P03" {
			t.Fatal("unlocked lineage", row.query, e)
		}
	}
	if c.Candidate.Source == checkpoint.DamageSourceCheckpointDisks {
		// Simulate the assignment boundary without publishing a command
		// receipt. Only the dedicated recovery exclusion should hide it.
		if _, err = tx.ExecContext(ctx, `SAVEPOINT pending_assignment`); err != nil {
			t.Fatal(err)
		}
		next := v.successor.Machine
		if _, err = tx.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256,previous_operation_id) VALUES($1,$2,$3,$4,$5,1,$6,$7)`, op, current.MachineID, current.NodeID, next.AssignmentID, next.Generation, next.NodeGeneration, current.OperationID); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, `UPDATE machines SET current_operation_id=$2,assignment_id=$3,generation=$4,desired_state='running',desired_revision=desired_revision+1,observed_state='pending',observed_at=NULL,runtime_started_at=NULL,runtime_stopped_at=NULL WHERE id=$1`, current.MachineID, op, next.AssignmentID, next.Generation); err != nil {
			t.Fatal(err)
		}
		var selected string
		if e := tx.QueryRowContext(ctx, nextMachineOperationSQL, current.NodeID, true).Scan(&selected); !errors.Is(e, sql.ErrNoRows) {
			t.Fatal("ordinary dispatcher selected recovery", e)
		}
		control := strings.Replace(nextMachineOperationSQL, "AND NOT EXISTS(SELECT 1 FROM checkpoint_damage_fences f WHERE f.recovery_operation_id=m.current_operation_id)", "", 1)
		if e := tx.QueryRowContext(ctx, control, current.NodeID, true).Scan(&selected); e != nil || selected != op {
			t.Fatal("dispatch control", e)
		}
		if _, err = tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT pending_assignment`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE machine_reservations SET compute_released_at=clock_timestamp() WHERE machine_id=$1`, current.MachineID); err != nil {
		t.Fatal(err)
	}
	if bad, e := lockDamageStartupLineage(ctx, tx, execProject, op); !errors.Is(e, ErrConflict) || bad.source.ID != "" {
		t.Fatal("missing compute reservation", e)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
}
