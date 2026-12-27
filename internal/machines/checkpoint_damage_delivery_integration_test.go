//go:build integration

package machines

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Isolate the production page query from lifecycle setup. No synthetic
// fence or operation enters the durable tables. Row 38 is pending
// with a stored result and must not be delivered again.
func TestCheckpointDamageRecoveryPage(t *testing.T) {
	_, db, ctx, _, _, _ := execStoreFixture(t)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, q := range []string{
		`CREATE TEMP TABLE checkpoint_damage_fences (recovery_operation_id text,project_id text,node_id text,recovery_result jsonb) ON COMMIT DROP`,
		`CREATE TEMP TABLE operations (id text,project_id text,action text,status text) ON COMMIT DROP`,
		`INSERT INTO checkpoint_damage_fences SELECT lpad(to_hex(i),32,'0'),'project',CASE WHEN i=34 THEN 'other' ELSE 'node' END,CASE WHEN i=38 THEN '{}'::jsonb END FROM generate_series(38,1,-1) i`,
		`INSERT INTO operations SELECT recovery_operation_id,CASE WHEN recovery_operation_id=lpad(to_hex(35),32,'0') THEN 'other' ELSE project_id END,
 CASE WHEN recovery_operation_id=lpad(to_hex(36),32,'0') THEN 'machine.start' ELSE 'machine.checkpoint.damage-recover' END,
 CASE WHEN recovery_operation_id=lpad(to_hex(37),32,'0') THEN 'completed' ELSE 'pending' END FROM checkpoint_damage_fences`,
	} {
		if _, err = tx.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	cursor := ""
	n := 0
	for _, size := range []int{32, 1, 0} {
		ids, e := damageIDPage(ctx, tx, "node", cursor)
		if e != nil || len(ids) != size {
			t.Fatal("page", size, len(ids), e)
		}
		for _, id := range ids {
			n++
			if id != fmt.Sprintf("%032x", n) {
				t.Fatal("missing or repeated operation", n, id)
			}
			cursor = id
		}
	}
}

func TestCheckpointDamageRecoveryHeldWriter(t *testing.T) {
	s, db, ctx, cert, start, template := execStoreFixture(t)
	second := execStoreMachine(t, s, ctx, cert, template, "second")
	damageFenceCapable(t, ctx, db, start.NodeID, true)
	if _, err := db.ExecContext(ctx, `UPDATE project_memberships SET role='operator' WHERE project_id=$1 AND user_id='viewer'`, execProject); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities||'{"checkpoint_damage_recovery":1}'::jsonb WHERE id=$1`, start.NodeID); err != nil {
		t.Fatal(err)
	}
	requests := make([]damageRecoveryRequest, 2)
	for i, c := range []Command{start, second} {
		key := fmt.Sprintf("pair-%d", i)
		current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, c, key)
		q, _, err := s.CheckpointDamageProbe(ctx, cert, current.OperationID, current.SHA256())
		if err != nil {
			t.Fatal(err)
		}
		o := damageObservationFor(q)
		bindCandidateJournal(t, ctx, db, &o.Diagnosis)
		if _, _, err = s.ObserveCheckpointDamage(ctx, cert, o); err != nil {
			t.Fatal(err)
		}
		if _, _, err = s.FenceCheckpointDamage(ctx, "operator", execProject, c.MachineID, key); err != nil {
			t.Fatal(err)
		}
		_, receipt := completeDamageFence(t, s, ctx, cert, false)
		requests[i] = damageRecoveryRequest{MachineID: c.MachineID, FenceOperationID: receipt.Command.OperationID, Source: checkpoint.DamageSourceOwnerDisks, AcknowledgeProcessLoss: true}
		if i == 1 {
			onCheckpointBoot(t, ctx, db, c.NodeID, current.CheckpointResume.Manifest.Compatibility)
		}
	}
	for i, actor := range []string{"operator", "viewer"} {
		if _, _, err := s.reserveDamageRecovery(ctx, actor, execProject, "recover-"+actor, requests[i]); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := s.pendingDamageIDs(ctx, cert, "")
	if err != nil || len(ids) != 2 || ids[0] >= ids[1] {
		t.Fatal("pending pair", ids, err)
	}
	first, e := s.loadDamageRecovery(ctx, cert, ids[0])
	if e != nil || first == nil {
		t.Fatal("before demotion", e)
	}
	if _, err = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id=(SELECT recovery_requested_by FROM checkpoint_damage_fences WHERE recovery_operation_id=$2)`, execProject, ids[0]); err != nil {
		t.Fatal(err)
	}
	if got, e := s.loadDamageRecovery(ctx, cert, ids[0]); !errors.Is(e, ErrUnauthorized) || got != nil {
		t.Fatal("demoted writer", e)
	}
	if g, e := s.AuthorizeDamageRecovery(ctx, cert, first.Recovery.Candidate.Fence.Command.Resume().Manifest.CheckpointID, ids[0], first.Recovery.SHA256(), "boot:"+strings.Repeat("a", 32)); !errors.Is(e, ErrUnauthorized) || g != (executiongrant.Grant{}) {
		t.Fatal("signed after writer demotion", e)
	}
	if held, e := s.NextDamageRecovery(ctx, cert, ""); e != nil || held == nil || held.OperationID != ids[0] || held.Command != nil {
		t.Fatal("held command disclosed", e)
	}
	if next, e := s.NextDamageRecovery(ctx, cert, ids[0]); e != nil || next == nil || next.OperationID != ids[1] || next.Command == nil {
		t.Fatal("held writer blocked delivery", e)
	}
	tail, err := s.pendingDamageIDs(ctx, cert, ids[0])
	if err != nil || len(tail) != 1 || tail[0] != ids[1] {
		t.Fatal("remaining recovery", err)
	}
	if got, e := s.loadDamageRecovery(ctx, cert, tail[0]); e != nil || got == nil || got.Machine.OperationID != ids[1] {
		t.Fatal("held request blocked successor", e)
	}
	other := damageOtherNode(t, ctx, db)
	if page, e := s.pendingDamageIDs(ctx, other, ""); e != nil || len(page) != 0 {
		t.Fatal("foreign page", e)
	}
	if got, e := s.loadDamageRecovery(ctx, other, ids[1]); !errors.Is(e, ErrUnauthorized) || got != nil {
		t.Fatal("foreign lookup", e)
	}
}
