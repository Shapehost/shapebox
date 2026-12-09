//go:build integration

package machines

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CKP-29: the CP commits a read-only refusal observation and the node never
// sees the acknowledgement. Every later request must leave the durable
// classification, the probe, the observed revision, the outbox and all holds
// exactly as committed: an identical re-post replays the stored result, while a
// new probe or a fresh re-observation is refused with ErrConflict (HTTP 409).
func TestCheckpointRefusalObservationAckLossReplayIsIdempotent(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	q, _, e := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, q.Resume.Manifest.CheckpointID))
	if e != nil {
		t.Fatal(e)
	}
	compat := q.Resume.CurrentCompatibility
	compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
	refused := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: compat, SourceExit: r.SuspendReceipt.SourceExit, OwnershipRevision: 1, ObservedAt: q.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
	first, replay, e := s.ObserveCheckpointRefusal(ctx, cert, refused)
	if e != nil || replay || !reflect.DeepEqual(first, refused) {
		t.Fatal("first observation", replay, e)
	}

	type durable struct {
		Observation, Probe, ObservedState string
		ObservedRevision                  int64
		Events, Outbox                    int
		ComputeHeld, StorageHeld          bool
		Operation                         string
		Generation                        int64
	}
	snapshot := func() durable {
		t.Helper()
		var d durable
		if e := db.QueryRowContext(ctx, `SELECT refusal_observation::text,refusal_probe::text FROM machine_checkpoints WHERE id=$1`, r.ID).Scan(&d.Observation, &d.Probe); e != nil {
			t.Fatal(e)
		}
		if e := db.QueryRowContext(ctx, `SELECT observed_state,observed_revision,current_operation_id,generation FROM machines WHERE id=$1`, current.MachineID).Scan(&d.ObservedState, &d.ObservedRevision, &d.Operation, &d.Generation); e != nil {
			t.Fatal(e)
		}
		if e := db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE event_type='machine.runtime_observed'),count(*) FROM outbox_events WHERE operation_id=$1`, current.OperationID).Scan(&d.Events, &d.Outbox); e != nil {
			t.Fatal(e)
		}
		if e := db.QueryRowContext(ctx, `SELECT compute_released_at IS NULL,released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&d.ComputeHeld, &d.StorageHeld); e != nil {
			t.Fatal(e)
		}
		return d
	}
	committed := snapshot()
	if committed.ObservedState != "resume_refused" || committed.Events < 1 || !committed.ComputeHeld || !committed.StorageHeld || committed.Operation != current.OperationID || committed.Generation != current.Generation {
		t.Fatalf("committed refusal state: %+v", committed)
	}

	// The node re-posts the exact observation it still holds in memory.
	for i := 0; i < 3; i++ {
		got, replay, e := s.ObserveCheckpointRefusal(ctx, cert, refused)
		if e != nil || !replay || !reflect.DeepEqual(got, refused) {
			t.Fatal("exact replay", i, replay, e)
		}
		if after := snapshot(); after != committed {
			t.Fatalf("replay %d changed durable state:\n got %+v\nwant %+v", i, after, committed)
		}
	}

	// The node restarted and lost the observation: it asks for a new probe.
	if _, _, e = s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("probe after committed observation", e)
	}
	if after := snapshot(); after != committed {
		t.Fatalf("refused probe changed durable state:\n got %+v\nwant %+v", after, committed)
	}

	// A fresh helper observation of the same refusal differs in ObservedAt and
	// must not overwrite or duplicate the committed classification.
	fresh := refused
	fresh.ObservedAt = refused.ObservedAt.Add(time.Second)
	if _, _, e = s.ObserveCheckpointRefusal(ctx, cert, fresh); !errors.Is(e, ErrConflict) {
		t.Fatal("fresh re-observation", e)
	}
	if after := snapshot(); after != committed {
		t.Fatalf("fresh re-observation changed durable state:\n got %+v\nwant %+v", after, committed)
	}

	// The explicit abort path does not depend on the lost acknowledgement.
	aborted, _, e := s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "cancel")
	if e != nil || aborted.AbortCommand == nil {
		t.Fatal("abort after lost acknowledgement", e)
	}
}
