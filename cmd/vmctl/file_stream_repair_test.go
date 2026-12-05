package main

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/guestfilestream"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/localhelper"
)

func repairArgs(extra ...string) []string {
	return append([]string{"--helper-config", "/etc/helper.json", "--operation", strings.Repeat("a", 32), "--command-sha", strings.Repeat("b", 64)}, extra...)
}

func TestFileStreamRepairInput(t *testing.T) {
	tid, rid := strings.Repeat("1", 32), strings.Repeat("7", 32)
	_, diag, e := fileStreamRepairInput(repairArgs())
	if e != nil || diag.Repair.Target != nil || diag.Repair.DryRun {
		t.Fatal("diagnosis", e)
	}
	_, q, e := fileStreamRepairInput(repairArgs("--transfer", tid, "--entry", "stray", "--kind", "unknown_entry", "--repair-id", rid, "--dry-run"))
	if e != nil || q.Repair.Target == nil || *q.Repair.Target != (guestfilestream.JournalFault{TransferID: tid, Entry: "stray", Kind: "unknown_entry"}) || !q.Repair.DryRun || q.Repair.RepairID != rid {
		t.Fatal("repair", e, q)
	}
	if _, q, e = fileStreamRepairInput(repairArgs("--transfer", tid, "--kind", "inconsistent", "--repair-id", rid)); e != nil || q.Repair.Target.Entry != "" {
		t.Fatal("transfer move", e)
	}
	for _, args := range [][]string{
		{"--operation", strings.Repeat("a", 32)},
		repairArgs("--dry-run"),
		repairArgs("--kind", "unknown_entry"),
		repairArgs("--transfer", tid, "--kind", "unknown_entry"),
		repairArgs("--transfer", tid, "--repair-id", rid),
		repairArgs("--transfer", tid, "--kind", "held_pending", "--repair-id", rid),
		repairArgs("--transfer", tid, "--kind", "damaged", "--repair-id", rid),
		repairArgs("--transfer", tid, "--kind", "quarantine_full", "--repair-id", rid),
		repairArgs("--transfer", tid, "--kind", "operator_repaired", "--repair-id", rid),
		repairArgs("--transfer", tid, "--entry", "../intent.json", "--kind", "unknown_entry", "--repair-id", rid),
		repairArgs("--transfer", tid, "--entry", "/etc/passwd", "--kind", "unknown_entry", "--repair-id", rid),
		repairArgs("--transfer", tid, "--entry", "..", "--kind", "unknown_entry", "--repair-id", rid),
		repairArgs("--transfer", "../" + tid[3:], "--kind", "unknown_entry", "--repair-id", rid),
		repairArgs("--transfer", tid, "--kind", "unknown_entry", "--repair-id", "x"),
		repairArgs("--transfer", tid, "--kind", "unknown_entry", "--repair-id", rid, "extra"),
	} {
		if _, _, e := fileStreamRepairInput(args); e == nil {
			t.Fatal("accepted", args)
		}
	}
	if _, _, e := fileStreamRepairInput(repairArgs("--transfer", tid, "--kind", "held_pending", "--repair-id", rid)); e == nil || !strings.Contains(e.Error(), "not repair-kind") {
		t.Fatal("held kind message", e)
	}
}

func TestFileStreamRepairOutcome(t *testing.T) {
	_, q, _ := fileStreamRepairInput(repairArgs("--transfer", strings.Repeat("1", 32), "--entry", "stray", "--kind", "unknown_entry", "--repair-id", strings.Repeat("7", 32)))
	if fileStreamRepairOutcome(q, guestfilestream.RepairReport{Version: 1, Refusal: guestfilestream.RepairMismatch}) == nil {
		t.Fatal("refusal succeeded")
	}
	if fileStreamRepairOutcome(q, guestfilestream.RepairReport{Version: 1}) == nil {
		t.Fatal("unapplied repair succeeded")
	}
	if fileStreamRepairOutcome(q, guestfilestream.RepairReport{Version: 1, Applied: true}) != nil {
		t.Fatal("applied repair failed")
	}
	q.Repair.DryRun = true
	if fileStreamRepairOutcome(q, guestfilestream.RepairReport{Version: 1}) != nil {
		t.Fatal("dry run failed")
	}
}

// postFileStreamRepair sends the exact request and accepts only a report
// bound to it.
func TestPostFileStreamRepair(t *testing.T) {
	dir, e := os.MkdirTemp("", "vfr")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "recovery.sock")
	listener, e := net.Listen("unix", path)
	if e != nil {
		t.Fatal(e)
	}
	_, q, _ := fileStreamRepairInput(repairArgs("--transfer", strings.Repeat("1", 32), "--entry", "stray", "--kind", "unknown_entry", "--repair-id", strings.Repeat("7", 32), "--dry-run"))
	var answer any
	var seen hostruntime.FileStreamRepairRequest
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != localhelper.OperatorFileStreamRepairPath || json.NewDecoder(r.Body).Decode(&seen) != nil {
			http.Error(w, "bad", 400)
			return
		}
		json.NewEncoder(w).Encode(answer)
	})}
	go server.Serve(listener)
	defer server.Close()
	plan := guestfilestream.RepairEvidence{Version: 1, RepairID: q.Repair.RepairID, TransferID: q.Repair.Target.TransferID, Entry: "stray", Kind: "unknown_entry", Action: "entry", Object: "file", Size: 1, Device: 1, Inode: 2}
	answer = guestfilestream.RepairReport{Version: 1, Plan: &plan}
	if r, e := postFileStreamRepair(path, q); e != nil || r.Plan == nil || *r.Plan != plan || seen.Repair.RepairID != q.Repair.RepairID || *seen.Repair.Target != *q.Repair.Target {
		t.Fatal("post", e, r, seen)
	}
	plan.Entry = "other"
	answer = guestfilestream.RepairReport{Version: 1, Plan: &plan}
	if _, e := postFileStreamRepair(path, q); e == nil {
		t.Fatal("report for another target accepted")
	}
	answer = map[string]any{"version": 1, "refusal": "not_found", "extra": true}
	if _, e := postFileStreamRepair(path, q); e == nil {
		t.Fatal("report with an unknown field accepted")
	}
}
