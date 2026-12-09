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

// TestRebootStoppedOwnerAuthorizedStopClaimedAndCollected binds the control
// plane half of the persistent-shutdown inventory family: a machine stopped
// through the ordinary authorized stop keeps its reservation (compute released,
// storage held), so the held-owner query claims it; it registers as a held
// owner (never a cleaned one), retires without a second compute release, and
// its collection removes the authorized-stop records with the rest of the
// owner directory and releases the held storage exactly once. Until the stop
// completes, the open stop refuses registration.
func TestRebootStoppedOwnerAuthorizedStopClaimedAndCollected(t *testing.T) {
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	f := &rebootCollectionCP{s: s, db: db, ctx: ctx, cert: cert, start: start, input: input}
	machine, op := start.MachineID, start.OperationID

	stop, _, e := s.Stop(ctx, "operator", execProject, machine, "authorized-stop")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeStop(ctx, cert, op, start.SHA256()); e != nil {
		t.Fatal("stop authority", e)
	}
	var raw []byte
	if e = db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE operation_id=$1`, op).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var observed RuntimeObservation
	if e = json.Unmarshal(raw, &observed); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	code := 0
	observed.ReportKey = strings.Repeat("9", 32)
	observed.ObservedAt = now
	observed.Status.State = "stopped"
	observed.Status.StoppedAt = &now
	observed.Status.Evidence.CleanupVerified = true
	// The final evidence S that StopAuthorized puts in the stopped record.
	observed.Status.Shutdown = &hostruntime.ShutdownEvidence{Version: 1, StopOperationID: stop.OperationID, StartOperationID: op, StartCommandSHA256: start.SHA256(), GuestBootID: observed.Status.GuestBootID, ProcessExited: true, ExitCode: &code, Outcome: "unconfirmed_exit"}
	if !observed.Status.ValidObservation() {
		t.Fatal("stopped status fixture invalid")
	}
	if _, _, e = s.ObserveRuntime(ctx, cert, observed); e != nil {
		t.Fatal("stopped observation", e)
	}

	// The host graph of a completed authorized stop: the stopped record and
	// its shutdown provenance, each bound to the start route.
	route := "fleet/" + op + ".json"
	for i, leaf := range []string{"persistent/" + op + ".stopped.json", "persistent-shutdown/" + op + ".intent.json"} {
		kind := "result"
		if i == 1 {
			kind = "intent"
		}
		path := "fleet/" + op + "/" + leaf
		input.Graph.Nodes = append(input.Graph.Nodes, hostruntime.RecoveryGraphNode{Kind: kind, OwnerOperationID: op, Path: path, Identity: hostruntime.ObjectIdentity{Device: 1, Inode: uint64(30 + i)}, Mode: 0600, Links: 1, Size: 400, ContentSHA256: strings.Repeat(string(rune('1'+i)), 64)})
		input.Graph.Edges = append(input.Graph.Edges, hostruntime.RecoveryGraphEdge{Kind: "command_parent", From: path, To: route})
	}
	sort.Slice(input.Graph.Nodes, func(i, j int) bool {
		a, b := input.Graph.Nodes[i], input.Graph.Nodes[j]
		return a.Kind+"\x00"+a.OwnerOperationID+"\x00"+a.Path < b.Kind+"\x00"+b.OwnerOperationID+"\x00"+b.Path
	})
	sort.Slice(input.Graph.Edges, func(i, j int) bool {
		a, b := input.Graph.Edges[i], input.Graph.Edges[j]
		return a.Kind+"\x00"+a.From+"\x00"+a.To < b.Kind+"\x00"+b.From+"\x00"+b.To
	})
	input.Registration.GraphSHA256 = input.Graph.SHA256()
	if !input.Registration.ValidFor(input.Graph) {
		t.Fatal("stopped-owner graph fixture invalid")
	}
	f.input = input

	// An open stop is unfinished machine authority: no registration.
	if e = s.RegisterRebootRoot(ctx, "admin", input); !errors.Is(e, ErrConflict) {
		t.Fatal("open stop registered", e)
	}
	if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: start.SHA256(), Status: observed.Status}); e != nil {
		t.Fatal("stop completion", e)
	}
	var compute, logical, disk bool
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL,released_at IS NOT NULL,disk_released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1`, machine).Scan(&compute, &logical, &disk); e != nil || !compute || logical || disk {
		t.Fatal("stopped machine must hold storage with compute released", compute, logical, disk, e)
	}

	f.register(t, input)
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	_, closure, e := loadRebootRegistration(ctx, tx, input.Registration.RegistrationID)
	tx.Rollback()
	if e != nil || len(closure.Reservations) != 1 || len(closure.Cleaned) != 0 {
		t.Fatal("stopped owner not claimed as held", closure, e)
	}
	if r := closure.Reservations[0]; r.MachineID != machine || !r.ComputeReleased {
		t.Fatal("stopped reservation binding", r)
	}

	f.retire(t, machine, true)
	var receipt []byte
	var observedState string
	if e = db.QueryRowContext(ctx, `SELECT r.compute_released_at IS NOT NULL,r.released_at IS NOT NULL,r.disk_released_at IS NOT NULL,r.reboot_compute_release_receipt::text,m.observed_state FROM machine_reservations r JOIN machines m ON m.id=r.machine_id WHERE r.machine_id=$1`, machine).Scan(&compute, &logical, &disk, &receipt, &observedState); e != nil {
		t.Fatal(e)
	}
	if !compute || logical || disk || receipt != nil || observedState != "reboot_retired" {
		t.Fatal("stopped retirement must not re-release compute", compute, logical, disk, string(receipt), observedState)
	}

	next := f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
	before := projectUsage(t, f)
	command, e := s.AdmitRebootCollection(ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect", true)
	if e != nil {
		t.Fatal("admit collection", e)
	}
	if _, e = s.AuthorizeRebootCollection(ctx, cert, command.OperationID, rebootObservation(input.Registration.CurrentGeneration)); e != nil {
		t.Fatal("authorize collection", e)
	}
	result := collectionReceipt(command, next.Graph, input.Registration.CurrentGeneration)
	removed := map[string]bool{}
	for _, r := range result.Resources {
		removed[r.Path] = true
	}
	for _, p := range []string{"fleet/" + op + "/persistent-shutdown", "fleet/" + op + "/persistent-shutdown/" + op + ".intent.json", "fleet/" + op + "/persistent/" + op + ".stopped.json"} {
		if !removed[p] {
			t.Fatal("collection omits", p)
		}
	}
	if e = s.CompleteRebootCollection(ctx, cert, command.OperationID, result); e != nil {
		t.Fatal("complete collection", e)
	}
	after := projectUsage(t, f)
	if after.Machines != before.Machines-1 || after.DiskMiB != before.DiskMiB-command.Reservations.MachineDiskMiB || after.VCPUs != before.VCPUs || after.MemoryMiB != before.MemoryMiB {
		t.Fatal("inexact stopped-owner release", before, after)
	}
	if e = db.QueryRowContext(ctx, `SELECT released_at IS NOT NULL,disk_released_at IS NOT NULL FROM machine_reservations WHERE machine_id=$1`, machine).Scan(&logical, &disk); e != nil || !logical || !disk {
		t.Fatal("stopped storage not released", logical, disk, e)
	}
}
