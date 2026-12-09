//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestexec"
)

func TestRebootInventoryGuestExecRetainedOutcomes(t *testing.T) {
	for _, outcome := range []string{"intent_only", "completed", "unknown", "expired", "expiry_interrupted"} {
		t.Run(outcome, func(t *testing.T) {
			q, add := inventoryFixture(t)
			owner := strings.Repeat("a", 32)
			add(owner, owner, 65536)
			q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
			root := q.FleetProfile.Workspace
			base := "fleet/" + owner + "/guest-exec/"
			id := strings.Repeat("8", 32)
			now := time.Now().UTC().Add(-24 * time.Hour)
			in := guestExecIntent{Version: 1, ExecID: id, CommandSHA256: strings.Repeat("9", 64), StartOperationID: owner, StartedAt: now, RetainUntil: now.Add(time.Hour)}
			inventoryJSON(t, root, base+id+".intent.json", in)
			zero := 0
			r := guestexec.Result{Version: 1, ExecID: id, CommandSHA256: in.CommandSHA256, Status: "completed", ExitCode: &zero, Stdout: []byte("PRIVATE-OUTPUT-MUST-NOT-ENTER-GRAPH"), StartedAt: now, CompletedAt: now.Add(time.Second)}
			if outcome == "unknown" {
				r.Status = "unknown"
				r.ExitCode = nil
				r.Stdout = nil
				r.ErrorCode = "transport_lost"
			}
			if outcome == "completed" || outcome == "unknown" || outcome == "expiry_interrupted" {
				inventoryJSON(t, root, base+id+".result.json", r)
			}
			if outcome == "expired" || outcome == "expiry_interrupted" {
				inventoryJSON(t, root, base+id+".expired.json", guestexec.Result{Version: 1, ExecID: id, CommandSHA256: in.CommandSHA256, Status: "rejected", ErrorCode: "result_expired", StartedAt: now, CompletedAt: in.RetainUntil})
			}
			before := map[string]string{}
			entries, _ := os.ReadDir(filepath.Join(root, base))
			for _, e := range entries {
				b, _ := os.ReadFile(filepath.Join(root, base, e.Name()))
				before[e.Name()] = string(b)
			}
			graph, e := InspectRecoveryInventory(context.Background(), q)
			if e != nil {
				t.Fatal(e)
			}
			raw, _ := json.Marshal(graph)
			if strings.Contains(string(raw), "PRIVATE-OUTPUT") || strings.Contains(string(raw), "transport_lost") {
				t.Fatal("private output/outcome copied to graph")
			}
			for name, want := range before {
				b, e := os.ReadFile(filepath.Join(root, base, name))
				if e != nil || string(b) != want {
					t.Fatal("inventory mutated retained record", e)
				}
			}
			after, _ := os.ReadDir(filepath.Join(root, base))
			if len(after) != len(before) {
				t.Fatal("inventory wrote expiration or result")
			}
			again, e := InspectRecoveryInventory(context.Background(), q)
			if e != nil || graph.SHA256() != again.SHA256() {
				t.Fatal("read-only replay changed", e)
			}
		})
	}
}

func TestRebootInventoryGuestExecRejectsCorruption(t *testing.T) {
	for _, bad := range []string{"orphan", "foreign_operation", "hash", "expiry_time", "unknown_payload", "result_status", "mode", "directory_owner", "oversize", "nested", "foreign_field", "request_window", "retirement_version", "expired_retirement_version"} {
		t.Run(bad, func(t *testing.T) {
			q, add := inventoryFixture(t)
			owner := strings.Repeat("a", 32)
			add(owner, owner, 65536)
			q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
			root := q.FleetProfile.Workspace
			base := "fleet/" + owner + "/guest-exec/"
			id := strings.Repeat("8", 32)
			now := time.Now().UTC()
			in := guestExecIntent{Version: 1, ExecID: id, CommandSHA256: strings.Repeat("9", 64), StartOperationID: owner, StartedAt: now, RetainUntil: now.Add(time.Hour)}
			r := guestexec.Result{Version: 1, ExecID: id, CommandSHA256: in.CommandSHA256, Status: "unknown", ErrorCode: "transport_lost", StartedAt: now, CompletedAt: now.Add(time.Second)}
			if bad == "request_window" {
				in.RequestWindowUnix = now.Unix()
			}
			if bad == "retirement_version" {
				r.RetirementVersion = 1
			}
			if bad == "foreign_operation" {
				in.StartOperationID = strings.Repeat("7", 32)
			}
			if bad == "hash" {
				r.CommandSHA256 = strings.Repeat("6", 64)
			}
			if bad == "unknown_payload" {
				r.Stdout = []byte("private")
			}
			if bad == "result_status" {
				r.Status = "fabricated"
			}
			if bad != "orphan" {
				inventoryJSON(t, root, base+id+".intent.json", in)
			}
			inventoryJSON(t, root, base+id+".result.json", r)
			if bad == "expired_retirement_version" {
				expired := guestexec.Result{Version: 1, RetirementVersion: 1, ExecID: id, CommandSHA256: in.CommandSHA256, Status: "rejected", ErrorCode: "result_expired", StartedAt: now, CompletedAt: in.RetainUntil}
				inventoryJSON(t, root, base+id+".expired.json", expired)
			}
			if bad == "expiry_time" {
				r.Status = "rejected"
				r.ErrorCode = "result_expired"
				inventoryJSON(t, root, base+id+".expired.json", r)
			}
			result := filepath.Join(root, base+id+".result.json")
			switch bad {
			case "mode":
				os.Chmod(result, 0644)
			case "directory_owner":
				os.Chown(filepath.Join(root, base), 65536, 65536)
			case "oversize":
				os.WriteFile(result, []byte(strings.Repeat(" ", 65537)), 0600)
			case "nested":
				inventoryJSON(t, root, base+"nested/"+id+".intent.json", in)
			case "foreign_field":
				os.WriteFile(result, []byte(`{"private":"unrecognized"}`), 0600)
			}
			if _, e := InspectRecoveryInventory(context.Background(), q); e == nil {
				t.Fatal("corrupt retained exec accepted")
			}
		})
	}
}

func TestRebootInventoryGuestExecJobJournal(t *testing.T) {
	for _, c := range []string{"valid", "foreign_operation", "bad_epoch", "name", "orphan_field", "mode"} {
		t.Run(c, func(t *testing.T) {
			q, add := inventoryFixture(t)
			owner := strings.Repeat("a", 32)
			add(owner, owner, 65536)
			q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
			root := q.FleetProfile.Workspace
			base := "fleet/" + owner + "/guest-exec-jobs/"
			id := strings.Repeat("8", 32)
			now := time.Now().UTC().Add(-time.Hour)
			in := guestJobIntent{Version: 1, JobID: id, CommandSHA256: strings.Repeat("9", 64), StartOperationID: owner, AgentEpoch: strings.Repeat("e", 32), StartedAt: now, RetainUntil: now.Add(2 * time.Hour)}
			name := id + ".json"
			switch c {
			case "foreign_operation":
				in.StartOperationID = strings.Repeat("7", 32)
			case "bad_epoch":
				in.AgentEpoch = "x"
			case "name":
				name = id + ".intent.json"
			}
			if c == "orphan_field" {
				raw, _ := json.Marshal(in)
				raw = append(raw[:len(raw)-1], []byte(`,"stdout":"PRIVATE"}`)...)
				if e := os.MkdirAll(filepath.Join(root, base), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(filepath.Join(root, base, name), raw, 0600); e != nil {
					t.Fatal(e)
				}
			} else {
				inventoryJSON(t, root, base+name, in)
			}
			if c == "mode" {
				os.Chmod(filepath.Join(root, base), 0750)
			}
			graph, e := InspectRecoveryInventory(context.Background(), q)
			if c != "valid" {
				if e == nil {
					t.Fatal("corrupt job journal accepted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			found := false
			for _, n := range graph.Nodes {
				found = found || (n.Path == base+name && n.Kind == "intent")
			}
			if !found {
				t.Fatal("job intent missing from the recovery graph")
			}
			// Inventory is read-only: an intent past retention is not removed.
			if _, e = os.Stat(filepath.Join(root, base, name)); e != nil {
				t.Fatal(e)
			}
		})
	}
}
