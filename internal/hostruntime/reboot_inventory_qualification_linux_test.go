//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func qualificationInventoryFixture(t *testing.T, failed bool, restricted ...bool) (RecoveryInventoryRequest, Receipt) {
	t.Helper()
	q, add := inventoryFixture(t, restricted...)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	q.OldGeneration.RuntimeProfile = q.FleetProfile.RuntimeProfile
	q.OldGeneration.RuntimeProfileSHA256 = q.FleetProfile.RuntimeProfileSHA256
	lane := q.FleetProfile
	lane.Workspace = filepath.Join(lane.Workspace, "qualification")
	lane.PersistentNetworkMode = "restricted_ipv4_egress"
	if e := os.MkdirAll(filepath.Join(lane.Workspace, "runs"), 0700); e != nil {
		t.Fatal(e)
	}
	generation := q.OldGeneration
	generation.ProfileSHA256 = profileHash(lane)
	identity := inventoryObject(t, lane.Workspace)
	generation.WorkspaceDevice, generation.WorkspaceInode = identity.Device, identity.Inode
	_, runner := fixture(t)
	if q.FleetProfile.RestrictedNetwork {
		runner.e.Network = networkPassedFixture()
	}
	if failed {
		runner.e.GuestReady = false
	}
	receipt, e := run(context.Background(), lane, testID, runner, func(context.Context, Profile) (HostGeneration, error) { return generation, nil })
	if e != nil || receipt.Success == failed {
		t.Fatal("production journal fixture", e, receipt.Success)
	}
	return q, receipt
}

func TestRebootInventoryQualificationCompletedProductionJournals(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failed_terminal"}[failed], func(t *testing.T) {
			q, receipt := qualificationInventoryFixture(t, failed)
			graph, e := InspectRecoveryInventory(context.Background(), q)
			if e != nil || !graph.Valid() || len(graph.QualificationDirectories) != 3 {
				t.Fatal("qualification inventory", e)
			}
			count := 0
			for _, node := range graph.Nodes {
				if node.Kind == "qualification" {
					count++
					if node.OwnerOperationID != "" {
						t.Fatal("qualification became selected owner")
					}
				}
			}
			if count != 2 {
				t.Fatal("missing pair", count)
			}
			again, e := InspectRecoveryInventory(context.Background(), q)
			if e != nil || again.SHA256() != graph.SHA256() {
				t.Fatal("replay changed", e)
			}
			raw, e := os.ReadFile(filepath.Join(q.FleetProfile.Workspace, "qualification/operations", testID+".receipt.json"))
			var after Receipt
			if e != nil || json.Unmarshal(raw, &after) != nil || after.Success != receipt.Success || after.Ready {
				t.Fatal("terminal evidence changed", e)
			}
			original := graph.SHA256()
			graph.QualificationDirectories[0].Identity.Inode++
			if graph.SHA256() == original {
				t.Fatal("directory identity not bound")
			}
		})
	}
}

func TestRebootInventoryQualificationRejectsUnsafeOrIncomplete(t *testing.T) {
	for _, bad := range []string{"boot", "machine", "helper", "cgroup", "workspace", "profile", "intent_generation", "intent_start", "no_cleanup", "ready", "v1", "missing_receipt", "fence", "active_run", "unknown", "directory_mode", "extra_directory", "unknown_field"} {
		t.Run(bad, func(t *testing.T) {
			q, r := qualificationInventoryFixture(t, false)
			root := q.FleetProfile.Workspace
			base := "qualification/operations/" + testID
			var in intent
			raw, e := os.ReadFile(filepath.Join(root, base+".intent.json"))
			if e != nil || json.Unmarshal(raw, &in) != nil {
				t.Fatal(e)
			}
			switch bad {
			case "boot":
				r.HostGeneration.BootID = "11111111-1111-1111-1111-111111111111"
			case "machine":
				r.HostGeneration.MachineIDHash = strings.Repeat("f", 64)
			case "helper":
				r.HostGeneration.HelperSHA256 = strings.Repeat("f", 64)
			case "cgroup":
				r.HostGeneration.CgroupDevice = 1
				r.HostGeneration.CgroupInode = 1
			case "workspace":
				r.HostGeneration.WorkspaceInode++
			case "profile":
				r.HostGeneration.ProfileSHA256 = q.OldGeneration.ProfileSHA256
			case "intent_generation":
				in.GenerationSHA256 = strings.Repeat("f", 64)
			case "intent_start":
				in.StartedAt = in.StartedAt.Add(1)
			case "no_cleanup":
				r.Evidence.CleanupVerified = false
			case "ready":
				r.Ready = true
			case "v1":
				r.Version = 1
				r.HostGeneration = nil
				r.GenerationSHA256 = ""
			}
			switch bad {
			case "boot", "machine", "helper", "cgroup", "workspace", "profile":
				r.GenerationSHA256 = r.HostGeneration.hash()
				in.GenerationSHA256 = r.GenerationSHA256
			}
			inventoryJSON(t, root, base+".intent.json", in)
			inventoryJSON(t, root, base+".receipt.json", r)
			switch bad {
			case "missing_receipt":
				e = os.Remove(filepath.Join(root, base+".receipt.json"))
			case "fence":
				inventoryJSON(t, root, "qualification/operations/"+strings.Repeat("9", 32)+".fence.json", map[string]int{"version": 1})
			case "active_run":
				inventoryJSON(t, root, "qualification/runs/active.json", map[string]int{"version": 1})
			case "unknown":
				inventoryJSON(t, root, "qualification/operations/unknown.json", map[string]int{"version": 1})
			case "directory_mode":
				e = os.Chmod(filepath.Join(root, "qualification/runs"), 0755)
			case "extra_directory":
				e = os.Mkdir(filepath.Join(root, "qualification/extra"), 0700)
			case "unknown_field":
				raw, _ = json.Marshal(r)
				raw = append(raw[:len(raw)-1], []byte(",\"foreign\":true}")...)
				e = os.WriteFile(filepath.Join(root, base+".receipt.json"), raw, 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = InspectRecoveryInventory(context.Background(), q); e == nil {
				t.Fatal("unsafe qualification accepted")
			}
		})
	}
}

// A lone receipt is a qualification history prune's committed midpoint (the
// intent goes first, the receipt last). It carries every field the intent
// does, so the same generation bindings apply; a receipt that fails them is
// still refused.
func TestRebootInventoryQualificationLoneReceipt(t *testing.T) {
	for _, bad := range []bool{false, true} {
		q, r := qualificationInventoryFixture(t, false)
		root := q.FleetProfile.Workspace
		base := "qualification/operations/" + testID
		if e := os.Remove(filepath.Join(root, base+".intent.json")); e != nil {
			t.Fatal(e)
		}
		if bad {
			r.HostGeneration.HelperSHA256 = strings.Repeat("f", 64)
			r.GenerationSHA256 = r.HostGeneration.hash()
			inventoryJSON(t, root, base+".receipt.json", r)
		}
		graph, e := InspectRecoveryInventory(context.Background(), q)
		if bad {
			if e == nil {
				t.Fatal("lone receipt of another generation accepted")
			}
			continue
		}
		if e != nil || !graph.Valid() {
			t.Fatal("lone receipt refused", e)
		}
		count := 0
		for _, node := range graph.Nodes {
			if node.Kind == "qualification" {
				count++
			}
		}
		if count != 1 {
			t.Fatal("lone receipt nodes", count)
		}
	}
}

// Exercise the final check used before retirement and collection publish intent.
// All mutations happen after both inventory walks, while the graph is pinned.
func TestRebootInventoryQualificationPinnedRevalidation(t *testing.T) {
	for _, change := range []string{"stable", "same_size_write", "identical_replacement", "late_entry", "cancel"} {
		t.Run(change, func(t *testing.T) {
			q, _ := qualificationInventoryFixture(t, false)
			lane := filepath.Join(q.FleetProfile.Workspace, "qualification")
			receipt := filepath.Join(lane, "operations", testID+".receipt.json")
			runs := filepath.Join(lane, "runs")
			late := filepath.Join(runs, "late")
			wantBytes, err := os.ReadFile(receipt)
			if err != nil {
				t.Fatal(err)
			}
			// Even on a coarse filesystem, a same-tick write or new entry
			// must advance the corresponding mtime from its captured value.
			old := time.Unix(1600000000, 0)
			for _, name := range []string{receipt, runs} {
				if err := os.Chtimes(name, old, old); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var pinned RecoveryGraph
			graph, err := inspectRecoveryInventoryPinned(ctx, q, func(g RecoveryGraph, revalidate func() error) error {
				pinned = g
				if err := revalidate(); err != nil {
					t.Fatal("stable inventory", err)
				}
				switch change {
				case "same_size_write":
					wantBytes[0] ^= 1
					if err := os.WriteFile(receipt, wantBytes, 0600); err != nil {
						t.Fatal(err)
					}
				case "identical_replacement":
					if err := os.WriteFile(receipt+".new", wantBytes, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(receipt+".new", receipt); err != nil {
						t.Fatal(err)
					}
				case "late_entry":
					if err := os.WriteFile(late, []byte("pending"), 0600); err != nil {
						t.Fatal(err)
					}
				case "cancel":
					cancel()
				}
				return revalidate()
			})
			if !pinned.Valid() {
				t.Fatal("did not reach readiness with valid graph", err)
			}
			if change == "stable" {
				if err != nil || !reflect.DeepEqual(graph, pinned) {
					t.Fatal("stable graph lost", err)
				}
			} else {
				wantErr := ErrRecoveryRequired
				if change == "cancel" {
					wantErr = context.Canceled
				}
				if !errors.Is(err, wantErr) || !reflect.DeepEqual(graph, RecoveryGraph{}) {
					t.Fatalf("want empty graph and %v, got valid=%v err=%v", wantErr, graph.Valid(), err)
				}
			}
			if got, err := os.ReadFile(receipt); err != nil || !bytes.Equal(got, wantBytes) {
				t.Fatal("inspection altered terminal receipt", err)
			}
			if change == "late_entry" {
				if got, err := os.ReadFile(late); err != nil || string(got) != "pending" {
					t.Fatal("inspection altered late entry", err)
				}
			}
		})
	}
}
