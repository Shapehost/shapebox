//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// retiredInventoryFixture is TestRebootInventoryAuthorizedStopOfRestartedStart's
// root: owner a, restarted start c (lineage, authorized stop records), so c's
// route has inbound edges from preparation, lineage and shutdown records.
func retiredInventoryFixture(t *testing.T) (RecoveryInventoryRequest, string, string) {
	t.Helper()
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	next := strings.Repeat("c", 32)
	original := add(owner, owner, 65536)
	add(owner, next, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	root := q.FleetProfile.Workspace
	base := "fleet/" + owner + "/"
	var started PersistentStatus
	raw, e := os.ReadFile(filepath.Join(root, base, "persistent", owner+".started.json"))
	if e != nil || json.Unmarshal(raw, &started) != nil {
		t.Fatal(e)
	}
	inventoryJSON(t, root, base+"persistent/"+owner+".stop-intent.json", started)
	inventoryJSON(t, root, base+"persistent/"+owner+".stopped.json", stoppedObservation(started))
	hash := sha256.Sum256([]byte("retained-disk"))
	record := restartRecord{Version: 1, Scope: "persistent_linux_restart", Spec: RestartSpec{OperationID: next, CommandSHA256: original.CommandSHA256, PreviousOperationID: owner, PreviousCommandSHA256: original.CommandSHA256, DiskOwnerOperationID: owner, Generation: 2}, ProfileSHA256: original.ProfileSHA256, RuntimeProfile: q.FleetProfile.RuntimeProfile, RuntimeProfileSHA256: q.FleetProfile.RuntimeProfileSHA256, Root: retainedDiskSeal{SHA256: hex.EncodeToString(hash[:]), Bytes: 13, Device: original.RootDisk.Device, Inode: original.RootDisk.Inode}, Data: retainedDiskSeal{SHA256: hex.EncodeToString(hash[:]), Bytes: 13, Device: original.DataDisk.Device, Inode: original.DataDisk.Inode}, PreparedAt: started.StartedAt.Add(2 * time.Minute)}
	for _, suffix := range []string{".intent.json", ".prepared.json", ".launch.json", ".successor.json", ".retired.json"} {
		id := next
		if suffix == ".successor.json" || suffix == ".retired.json" {
			id = owner
		}
		inventoryJSON(t, root, base+"persistent-lineage/"+id+suffix, record)
	}
	if e = os.RemoveAll(filepath.Join(root, base, "persistent-disks", owner)); e != nil {
		t.Fatal(e)
	}
	if _, e = stopAuthorizedInFixture(t, filepath.Join(root, "fleet", owner), next, "request-fallback-forced"); e != nil {
		t.Fatal("authorized stop", e)
	}
	return q, owner, next
}

func retireInventoryRoute(t *testing.T, q RecoveryInventoryRequest, owner, id, state string) {
	t.Helper()
	fleet := filepath.Join(q.FleetProfile.Workspace, "fleet")
	raw, err := os.ReadFile(filepath.Join(fleet, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	v := []fleetRouteVictim{{Owner: owner, OperationID: id, Raw: raw}}
	switch state {
	case "T0":
	case "T1":
		fd, err := os.Open(fleet)
		if err != nil {
			t.Fatal(err)
		}
		defer fd.Close()
		if err = retireFleetRouteCopies(int(fd.Fd()), owner, v); err != nil {
			t.Fatal(err)
		}
	case "T2":
		if err = retireFleetRoutes(context.Background(), fleet, v); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRebootInventoryRetiredRouteStates: in T0, T1 and T2 the inventory
// accepts the root with exactly one Route node per operation and the same
// operations; in T2 every edge that named the live route names the retired
// one; in T1 the copy is a route-copy node bound to its live twin.
func TestRebootInventoryRetiredRouteStates(t *testing.T) {
	type summary struct {
		operations []string
		edges      int
	}
	var base summary
	for _, state := range []string{"T0", "T1", "T2"} {
		t.Run(state, func(t *testing.T) {
			q, owner, next := retiredInventoryFixture(t)
			retireInventoryRoute(t, q, owner, next, state)
			graph, err := InspectRecoveryInventory(context.Background(), q)
			if err != nil || !graph.Valid() {
				t.Fatal("inventory refused", state, err)
			}
			live, retired := "fleet/"+next+".json", "fleet/"+owner+"/retired-routes/"+next+".json"
			routeNodes := map[string][]string{}
			copies := 0
			for _, n := range graph.Nodes {
				if n.Route != nil {
					routeNodes[n.Route.OperationID] = append(routeNodes[n.Route.OperationID], n.Path)
				}
				if n.Kind == "route-copy" {
					copies++
					if state != "T1" || n.Path != retired || n.OwnerOperationID != owner {
						t.Fatal("unexpected route-copy", n.Path)
					}
				}
			}
			var ops []string
			for op, paths := range routeNodes {
				if len(paths) != 1 {
					t.Fatalf("%s has %d Route nodes", op, len(paths))
				}
				ops = append(ops, op)
			}
			sort.Strings(ops)
			want := map[string]string{"T0": live, "T1": live, "T2": retired}[state]
			if routeNodes[next][0] != want || copies != map[string]int{"T1": 1}[state] {
				t.Fatalf("route node %v, copies %d", routeNodes[next], copies)
			}
			into := map[string]int{}
			copyEdge := false
			for _, e := range graph.Edges {
				into[e.To]++
				copyEdge = copyEdge || (e.From == retired && e.To == live)
			}
			if state == "T2" && (into[live] != 0 || into[retired] == 0) {
				t.Fatalf("T2 edges still name the live route: %d live, %d retired", into[live], into[retired])
			}
			if (state == "T1") != copyEdge {
				t.Fatal("route-copy edge", copyEdge)
			}
			s := summary{operations: ops, edges: into[want]}
			if state == "T1" {
				s.edges-- // the copy's own edge
			}
			if state == "T0" {
				base = s
			} else if strings.Join(s.operations, ",") != strings.Join(base.operations, ",") || s.edges != base.edges {
				t.Fatalf("%s summary %+v, T0 %+v", state, s, base)
			}
			// The root history budget's projection: edges never exceed the
			// walked entry count (fleet_history_budget.go).
			entries, err := rootHistoryEntries(q.FleetProfile.Workspace, MaxRebootGraphNodes)
			if err != nil || len(graph.Edges) > entries {
				t.Fatalf("%d edges, %d entries (%v)", len(graph.Edges), entries, err)
			}
		})
	}
}

func TestRebootInventoryRefusesUnsafeRetiredRoutes(t *testing.T) {
	for _, kind := range []string{"owner-route", "non-canonical", "differs-T1", "foreign-owner", "nested", "renamed", "mode"} {
		t.Run(kind, func(t *testing.T) {
			q, owner, next := retiredInventoryFixture(t)
			fleet := filepath.Join(q.FleetProfile.Workspace, "fleet")
			state := "T2"
			if kind == "differs-T1" {
				state = "T1"
			}
			retireInventoryRoute(t, q, owner, next, state)
			dir := filepath.Join(fleet, owner, fleetRetiredRouteFamily)
			copyPath := filepath.Join(dir, next+".json")
			raw, err := os.ReadFile(copyPath)
			if err != nil {
				t.Fatal(err)
			}
			var route fleetEntry
			if err = json.Unmarshal(raw, &route); err != nil {
				t.Fatal(err)
			}
			put := func(path string, b []byte) {
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "owner-route":
				b, _ := os.ReadFile(filepath.Join(fleet, owner+".json"))
				put(filepath.Join(dir, owner+".json"), b)
			case "non-canonical":
				put(copyPath, append(raw, ' '))
			case "differs-T1":
				changed := route
				changed.CommandSHA256 = strings.Repeat("9", 64)
				b, _ := json.Marshal(changed)
				put(copyPath, b)
			case "foreign-owner":
				changed := route
				changed.Owner = strings.Repeat("f", 32)
				b, _ := json.Marshal(changed)
				put(copyPath, b)
			case "nested":
				if err = os.Remove(copyPath); err != nil {
					t.Fatal(err)
				}
				put(filepath.Join(dir, "x", next+".json"), raw)
			case "renamed":
				if err = os.Rename(copyPath, filepath.Join(dir, strings.Repeat("9", 32)+".json")); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err = os.Chmod(copyPath, 0640); err != nil {
					t.Fatal(err)
				}
			}
			if _, err = InspectRecoveryInventory(context.Background(), q); err == nil {
				t.Fatal("unsafe retired route inventoried")
			}
		})
	}
}
