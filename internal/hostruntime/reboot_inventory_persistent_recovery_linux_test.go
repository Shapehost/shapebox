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
)

// deadOwnerRecoveryFixture builds an inventory root whose owner's started
// runtime was retired by the real RecoverStopped writer (recoverStopped with
// accepting proofs: the fixture has no cgroup or process to prove absent).
// The writer leaves the intent, the receipt and persistent/<start>.stopped.json.
func deadOwnerRecoveryFixture(t *testing.T) (RecoveryInventoryRequest, string, RecoveryReceipt) {
	t.Helper()
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	p := q.FleetProfile
	p.Workspace = filepath.Join(q.FleetProfile.Workspace, "fleet", owner)
	p.UID, p.GID = 65536, 65536
	p.PersistentNetworkMode = "isolated_no_nic"
	m := &PersistentManager{ctx: context.Background(), p: p}
	request := RecoveryRequest{OperationID: owner, CommandSHA256: strings.Repeat("b", 64), RecoveryID: strings.Repeat("7", 32)}
	receipt, e := m.recoverStopped(context.Background(), request, recoveryOK, recoveryOK)
	if e != nil || !receipt.Valid() {
		t.Fatal("recover", e)
	}
	return q, owner, receipt
}

func TestRebootInventoryAcceptsDeadOwnerRecoveryWriterOutput(t *testing.T) {
	q, owner, receipt := deadOwnerRecoveryFixture(t)
	root := q.FleetProfile.Workspace
	for _, name := range []string{"persistent-recovery/" + owner + ".intent.json", "persistent-recovery/" + owner + ".receipt.json", "persistent/" + owner + ".stopped.json"} {
		if _, e := os.Stat(filepath.Join(root, "fleet", owner, name)); e != nil {
			t.Fatal("writer did not produce", name, e)
		}
	}
	graph, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	kinds := map[string]string{}
	for _, n := range graph.Nodes {
		kinds[n.Path] = n.Kind
	}
	base := "fleet/" + owner + "/persistent-recovery/" + owner
	if kinds[base+".intent.json"] != "intent" || kinds[base+".receipt.json"] != "result" {
		t.Fatalf("recovery records not in graph: %v", kinds)
	}
	edges := map[string]bool{}
	for _, edge := range graph.Edges {
		edges[edge.From+">"+edge.To] = true
	}
	if !edges[base+".receipt.json>"+base+".intent.json"] || !edges["fleet/"+owner+"/persistent/"+owner+".stopped.json>"+base+".receipt.json"] {
		t.Fatal("recovery provenance edges missing")
	}
	again, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || again.SHA256() != graph.SHA256() {
		t.Fatal("read-only replay differs", e)
	}
	if !receipt.Status.StoppedAt.Equal(receipt.RecoveredAtUTC) {
		t.Fatal("fixture receipt shape")
	}
}

func TestRebootInventoryRefusesTamperedDeadOwnerRecovery(t *testing.T) {
	// rewrite decodes a record into its writer type, mutates it and writes it
	// back in the writer's encoding, so only the mutated field differs.
	rewrite := func(t *testing.T, root, relative string, value any, mutate func()) {
		t.Helper()
		file := filepath.Join(root, relative)
		raw, e := os.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal(raw, value); e != nil {
			t.Fatal(e)
		}
		mutate()
		if e = os.Remove(file); e != nil {
			t.Fatal(e)
		}
		inventoryJSON(t, root, relative, value)
	}
	cases := []struct {
		name   string
		reason string
		path   string
		apply  func(*testing.T, string, string)
	}{
		{"intent_only", RecoveryRefusalUnfinishedDeadOwnerRecovery, "persistent-recovery/%.intent.json", func(t *testing.T, root, owner string) {
			for _, name := range []string{"persistent-recovery/" + owner + ".receipt.json", "persistent/" + owner + ".stopped.json"} {
				if e := os.Remove(filepath.Join(root, "fleet", owner, name)); e != nil {
					t.Fatal(e)
				}
			}
		}},
		{"stopped_unpublished", RecoveryRefusalUnfinishedDeadOwnerRecovery, "persistent-recovery/%.receipt.json", func(t *testing.T, root, owner string) {
			if e := os.Remove(filepath.Join(root, "fleet", owner, "persistent", owner+".stopped.json")); e != nil {
				t.Fatal(e)
			}
		}},
		{"receipt_without_intent", RecoveryRefusalDeadOwnerRecoveryRecord, "persistent-recovery/%.receipt.json", func(t *testing.T, root, owner string) {
			if e := os.Remove(filepath.Join(root, "fleet", owner, "persistent-recovery", owner+".intent.json")); e != nil {
				t.Fatal(e)
			}
		}},
		{"intent_prepared_hash", RecoveryRefusalDeadOwnerRecoveryRecord, "persistent-recovery/%.intent.json", func(t *testing.T, root, owner string) {
			var v persistentRecoveryIntent
			rewrite(t, root, "fleet/"+owner+"/persistent-recovery/"+owner+".intent.json", &v, func() { v.PreparedSHA256 = strings.Repeat("0", 64) })
		}},
		{"intent_scope", RecoveryRefusalDeadOwnerRecoveryRecord, "persistent-recovery/%.intent.json", func(t *testing.T, root, owner string) {
			var v persistentRecoveryIntent
			rewrite(t, root, "fleet/"+owner+"/persistent-recovery/"+owner+".intent.json", &v, func() { v.Scope = "persistent_linux_recovery" })
		}},
		{"receipt_recovery_id", RecoveryRefusalDeadOwnerRecoveryRecord, "persistent-recovery/%.receipt.json", func(t *testing.T, root, owner string) {
			var v RecoveryReceipt
			rewrite(t, root, "fleet/"+owner+"/persistent-recovery/"+owner+".receipt.json", &v, func() { v.RecoveryID = strings.Repeat("8", 32) })
		}},
		{"receipt_cause", RecoveryRefusalDeadOwnerRecoveryRecord, "persistent-recovery/%.receipt.json", func(t *testing.T, root, owner string) {
			var v RecoveryReceipt
			rewrite(t, root, "fleet/"+owner+"/persistent-recovery/"+owner+".receipt.json", &v, func() { v.Cause = "operator_requested" })
		}},
		{"stopped_differs", RecoveryRefusalDeadOwnerRecoveryRecord, "persistent/%.stopped.json", func(t *testing.T, root, owner string) {
			var v PersistentStatus
			rewrite(t, root, "fleet/"+owner+"/persistent/"+owner+".stopped.json", &v, func() {
				later := v.StoppedAt.Add(time.Second)
				v.StoppedAt = &later
			})
		}},
		{"unknown_name", RecoveryRefusalDeadOwnerRecoveryRecord, "persistent-recovery/%.retired.json", func(t *testing.T, root, owner string) {
			inventoryJSON(t, root, "fleet/"+owner+"/persistent-recovery/"+owner+".retired.json", persistentRecoveryIntent{Version: 1})
		}},
		{"unrouted_start", RecoveryRefusalDeadOwnerRecoveryRecord, "persistent-recovery/" + strings.Repeat("9", 32) + ".intent.json", func(t *testing.T, root, owner string) {
			raw, e := os.ReadFile(filepath.Join(root, "fleet", owner, "persistent-recovery", owner+".intent.json"))
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(root, "fleet", owner, "persistent-recovery", strings.Repeat("9", 32)+".intent.json"), raw, 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"intent_mode", RecoveryRefusalDeadOwnerRecoveryRecord, "persistent-recovery/%.intent.json", func(t *testing.T, root, owner string) {
			if e := os.Chmod(filepath.Join(root, "fleet", owner, "persistent-recovery", owner+".intent.json"), 0640); e != nil {
				t.Fatal(e)
			}
		}},
		// A second name outside the registered root (same filesystem): the
		// captured receipt is no longer the writer's single-link file.
		{"receipt_hard_link", "unsupported_object_or_byte_bound", "persistent-recovery/%.receipt.json", func(t *testing.T, root, owner string) {
			if e := os.Link(filepath.Join(root, "fleet", owner, "persistent-recovery", owner+".receipt.json"), filepath.Join(filepath.Dir(root), "receipt-link.json")); e != nil {
				t.Fatal(e)
			}
		}},
		{"receipt_symlink", "", "", func(t *testing.T, root, owner string) {
			dir := filepath.Join(root, "fleet", owner, "persistent-recovery")
			if e := os.Remove(filepath.Join(dir, owner+".receipt.json")); e != nil {
				t.Fatal(e)
			}
			if e := os.Symlink(owner+".intent.json", filepath.Join(dir, owner+".receipt.json")); e != nil {
				t.Fatal(e)
			}
		}},
		{"directory_mode", RecoveryRefusalDeadOwnerRecoveryRecord, "persistent-recovery", func(t *testing.T, root, owner string) {
			if e := os.Chmod(filepath.Join(root, "fleet", owner, "persistent-recovery"), 0750); e != nil {
				t.Fatal(e)
			}
		}},
		{"nested_directory", RecoveryRefusalDeadOwnerRecoveryRecord, "persistent-recovery/nested", func(t *testing.T, root, owner string) {
			if e := os.Mkdir(filepath.Join(root, "fleet", owner, "persistent-recovery", "nested"), 0700); e != nil {
				t.Fatal(e)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q, owner, _ := deadOwnerRecoveryFixture(t)
			if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
				t.Fatal("baseline refused", e)
			}
			c.apply(t, q.FleetProfile.Workspace, owner)
			path := ""
			if c.path != "" {
				path = "fleet/" + owner + "/" + strings.ReplaceAll(c.path, "%", owner)
			}
			requireShutdownRefusal(t, q, c.reason, path)
		})
	}
}
