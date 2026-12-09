//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// TestRebootRegistrationRefusesTransitionAdmittedOwner pins the control-plane
// half of the transition group's refusal (the host half is
// hostruntime.RecoveryRefusalTransitionHistory) at the real registration call
// site, RegisterRebootRoot.
//
// Transition admission (admitCheckpointTransitionTx) records the attempt as a
// machine incarnation on the transition's target node generation, which
// ResumeTransitionProof requires to differ from the checkpoint's source
// generation. A reboot registration binds exactly one old generation. A
// machine that was ever transition-admitted therefore has incarnations on two
// generations, and its root cannot be registered under either one, for any
// phase the transition later reached. That holds even when the host never
// received the attempt (admitted, never delivered), so its inventory holds no
// transition record and would be accepted. The fixture applies admission's
// exact incarnation write; the full admission transaction needs a
// transition-qualified node generation that cannot also form a valid reboot
// graph (see the report).
//
// Every case is a refusal that writes nothing. A held peer on the same root is
// blocked too, because a held owner can never be omitted from the graph.
// Removing the transition incarnation makes the same registration succeed, so
// the refusal is caused exactly by that row.
func TestRebootRegistrationRefusesTransitionAdmittedOwner(t *testing.T) {
	s, db, ctx, _, start, input := rebootCPFixture(t, true)
	machine := start.MachineID
	var peer hostruntime.RecoveryOwnerProfile
	for _, o := range input.Graph.Owners {
		if o.MachineID != machine {
			peer = o
		}
	}
	if peer.MachineID == "" {
		t.Fatal("fixture has no peer owner")
	}
	old := input.Registration.OldGeneration
	// The target generation differs from the source only in the helper, the
	// difference ValidateCheckpointTransitionDiff permits.
	target := old
	artifacts := *old.Artifacts
	artifacts.Helper = strings.Repeat("7", 64)
	target.Artifacts = &artifacts
	target.HelperSHA256 = artifacts.Helper
	targetHash := rebootTestHash(target)
	if targetHash == input.Registration.OldGenerationSHA256 {
		t.Fatal("target generation equals source")
	}
	transition := strings.Repeat("7", 32)
	var generation int64
	if e := db.QueryRowContext(ctx, `SELECT max(generation) FROM machine_incarnations WHERE machine_id=$1`, machine).Scan(&generation); e != nil {
		t.Fatal(e)
	}
	admit := func() {
		t.Helper()
		if _, e := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,'machine.checkpoint-transition','transition-admit',decode(repeat('a',64),'hex'),jsonb_build_object('machine_id',$3::text))`, transition, execProject, machine); e != nil {
			t.Fatal(e)
		}
		// Exactly the incarnation admitCheckpointTransitionTx writes.
		if _, e := db.ExecContext(ctx, `INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256,previous_operation_id) VALUES($1,$2,$3,$4,$5,1,$6,$7)`, transition, machine, start.NodeID, strings.Repeat("8", 32), generation+1, targetHash, start.OperationID); e != nil {
			t.Fatal(e)
		}
	}
	admit()
	registrations := func(t *testing.T) int {
		t.Helper()
		var n int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM node_recovery_registrations`).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	register := func(t *testing.T, id string, g hostruntime.RecoveryGraph, oldGeneration hostruntime.HostGeneration) error {
		t.Helper()
		r := input.Registration
		r.RegistrationID = id
		r.OldGeneration = oldGeneration
		r.OldGenerationSHA256 = rebootTestHash(oldGeneration)
		current := oldGeneration
		current.BootID = r.CurrentGeneration.BootID
		current.WorkspaceInode = r.CurrentGeneration.WorkspaceInode
		r.CurrentGeneration = current
		r.CurrentGenerationSHA256 = rebootTestHash(current)
		r.GraphSHA256 = g.SHA256()
		now := time.Now().UTC()
		r.IssuedAt, r.ExpiresAt = now, now.Add(10*time.Minute)
		if !r.ValidFor(g) {
			t.Fatal("invalid registration case", id)
		}
		return s.RegisterRebootRoot(ctx, "admin", RebootRegistration{Registration: r, Graph: g})
	}
	peerOnly := input.Graph
	peerOnly.Owners = []hostruntime.RecoveryOwnerProfile{peer}
	peerOnly.Nodes = nil
	for _, n := range input.Graph.Nodes {
		if n.OwnerOperationID == peer.OwnerOperationID {
			peerOnly.Nodes = append(peerOnly.Nodes, n)
		}
	}
	// The host graph also carries the transition attempt's route (a delivered
	// attempt): only the generation rule now stands between the incarnation
	// and the command lookup, so this case fails if that rule is removed.
	routed := input.Graph
	routed.Nodes = append([]hostruntime.RecoveryGraphNode(nil), input.Graph.Nodes...)
	for _, n := range input.Graph.Nodes {
		if n.Route != nil && n.Route.OperationID == start.OperationID {
			route := *n.Route
			route.OperationID = transition
			route.CommandSHA256 = strings.Repeat("9", 64)
			n.Route = &route
			n.Path = "fleet/" + transition + ".json"
			n.Identity.Inode = 99
			n.ContentSHA256 = strings.Repeat("9", 64)
			routed.Nodes = append(routed.Nodes, n)
		}
	}
	if len(routed.Nodes) != len(input.Graph.Nodes)+1 {
		t.Fatal("transition route not added")
	}
	sort.Slice(routed.Nodes, func(i, j int) bool {
		a, b := routed.Nodes[i], routed.Nodes[j]
		return a.Kind+"\x00"+a.OwnerOperationID+"\x00"+a.Path < b.Kind+"\x00"+b.OwnerOperationID+"\x00"+b.Path
	})
	// The node is also qualified on the target generation, as after the
	// helper upgrade the transition targets.
	targetRaw, e := json.Marshal(target)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) SELECT repeat('9',32),node_id,repeat('9',32),epoch+1,$1,repeat('e',64),jsonb_set(receipt,'{host_generation}',$2::jsonb),clock_timestamp(),clock_timestamp()+interval '15 minutes' FROM node_qualifications WHERE node_id=$3 AND generation_sha256=$4`, targetHash, string(targetRaw), start.NodeID, input.Registration.OldGenerationSHA256); e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		name       string
		graph      hostruntime.RecoveryGraph
		generation hostruntime.HostGeneration
	}{
		{"source-generation", input.Graph, old},
		{"source-generation-with-transition-route", routed, old},
		{"source-generation-peer-only", peerOnly, old},
		{"target-generation", input.Graph, target},
		{"target-generation-peer-only", peerOnly, target},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := registrations(t)
			if e := register(t, strings.Repeat("c", 32), c.graph, c.generation); !errors.Is(e, ErrConflict) {
				t.Fatal("root holding a transition-admitted owner registered", e)
			}
			if registrations(t) != before {
				t.Fatal("refused registration wrote state")
			}
		})
	}
	// Revert the admission's rows: the identical source-generation
	// registration is now accepted.
	if _, e := db.ExecContext(ctx, `DELETE FROM machine_incarnations WHERE operation_id=$1`, transition); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `DELETE FROM operations WHERE id=$1`, transition); e != nil {
		t.Fatal(e)
	}
	if e := register(t, strings.Repeat("c", 32), input.Graph, old); e != nil {
		t.Fatal("registration without the transition incarnation refused", e)
	}
	if registrations(t) != 1 {
		t.Fatal("accepted registration not recorded")
	}
}

// TestTransitionAdmissionIncarnationIsCrossGeneration pins the premise that
// TestRebootRegistrationRefusesTransitionAdmittedOwner emulates: the real
// admission transaction, before anything is delivered, appends exactly one
// machine incarnation, on the transition's target node generation, after
// incarnations that are all on the checkpoint's source generation. Its row
// has the shape the reboot test inserts (same machine and node, the next
// generation, epoch 1, the previous operation). If admission ever wrote the
// attempt on the source generation, deferred it to delivery, or put it on
// another node, the reboot test would no longer model admission and this
// test fails.
func TestTransitionAdmissionIncarnationIsCrossGeneration(t *testing.T) {
	s, db, ctx, cert, old, p, ev, artifact := transitionPreparationFixture(t)
	if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); e != nil {
		t.Fatal(e)
	}
	prep, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AcceptCheckpointTransitionPreparation(ctx, cert, prep.ID, ev.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id=$3`, ev.TargetNodeGenerationSHA256, old.Template.EffectiveRuntimeProfile().SHA256(), old.NodeID); e != nil {
		t.Fatal(e)
	}
	if ev.SourceNodeGenerationSHA256 == ev.TargetNodeGenerationSHA256 {
		t.Fatal("fixture transition does not change generation")
	}
	type incarnation struct {
		operation, node, assignment, generationSHA256, previous string
		generation, epoch                                       int64
	}
	read := func() []incarnation {
		t.Helper()
		rows, e := db.QueryContext(ctx, `SELECT operation_id,node_id,assignment_id,node_generation_sha256,COALESCE(previous_operation_id,''),generation,assignment_epoch FROM machine_incarnations WHERE machine_id=$1 ORDER BY generation`, old.MachineID)
		if e != nil {
			t.Fatal(e)
		}
		defer rows.Close()
		var out []incarnation
		for rows.Next() {
			var i incarnation
			if e := rows.Scan(&i.operation, &i.node, &i.assignment, &i.generationSHA256, &i.previous, &i.generation, &i.epoch); e != nil {
				t.Fatal(e)
			}
			out = append(out, i)
		}
		if e := rows.Err(); e != nil {
			t.Fatal(e)
		}
		return out
	}
	before := read()
	if len(before) == 0 {
		t.Fatal("fixture machine has no incarnation")
	}
	var current string
	if e = db.QueryRowContext(ctx, `SELECT current_operation_id FROM machines WHERE id=$1`, old.MachineID).Scan(&current); e != nil {
		t.Fatal(e)
	}
	for _, i := range before {
		if i.generationSHA256 != ev.SourceNodeGenerationSHA256 || i.node != old.NodeID {
			t.Fatal("pre-admission incarnation off the source generation", i)
		}
	}
	admitted, _, e := admitTransitionTest(ctx, s, db, old.MachineID, "admit", prep.ID)
	if e != nil {
		t.Fatal("admission", e)
	}
	after := read()
	if len(after) != len(before)+1 {
		t.Fatalf("admission wrote %d incarnations", len(after)-len(before))
	}
	for n := range before {
		if after[n] != before[n] {
			t.Fatal("admission rewrote a source incarnation", after[n])
		}
	}
	last := after[len(after)-1]
	var prior *incarnation
	for n := range before {
		if before[n].operation == current {
			prior = &before[n]
		}
	}
	c := admitted.Command
	if prior == nil || last.operation != c.OperationID || last.node != old.NodeID || last.assignment != c.AssignmentID || last.generation != prior.generation+1 || last.epoch != 1 || last.previous != current {
		t.Fatal("transition incarnation shape differs from the reboot test's emulation", last, prior, current)
	}
	if last.generationSHA256 != ev.TargetNodeGenerationSHA256 || last.generationSHA256 == ev.SourceNodeGenerationSHA256 || c.NodeGeneration != last.generationSHA256 {
		t.Fatal("transition incarnation not on the target generation", last)
	}
	// Exactly the predicate validateRebootOwnership applies per owner: the
	// machine's incarnations on its node now span two generations, so no
	// single-generation registration can hold it.
	var generations int
	if e = db.QueryRowContext(ctx, `SELECT count(DISTINCT node_generation_sha256) FROM machine_incarnations WHERE machine_id=$1 AND node_id=$2`, old.MachineID, old.NodeID).Scan(&generations); e != nil {
		t.Fatal(e)
	}
	if generations != 2 {
		t.Fatal("admitted machine incarnations span", generations, "generations")
	}
}
