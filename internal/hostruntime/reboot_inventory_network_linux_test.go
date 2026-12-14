//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func inventoryOrdinaryNetworkGroup(t *testing.T, gid int) {
	q, add := inventoryFixture(t)
	id := strings.Repeat("a", 32)
	p := add(id, id, 65536)
	q.Owners = []RecoveryOwnerClaim{{id, strings.Repeat("b", 32), strings.Repeat("c", 32)}}
	root := q.FleetProfile.Workspace
	base := "fleet/" + id + "/"
	read := func(name string, out any) {
		raw, e := os.ReadFile(filepath.Join(root, name))
		if e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal(raw, out); e != nil {
			t.Fatal(e)
		}
	}
	derived := q.FleetProfile
	derived.Workspace = filepath.Join(root, "fleet", id)
	derived.UID, derived.GID = 65536, 65536
	derived.PersistentNetworkMode = "restricted_ipv4_egress"
	var route fleetEntry
	read("fleet/"+id+".json", &route)
	route.NetworkMode = derived.PersistentNetworkMode
	inventoryJSON(t, root, "fleet/"+id+".json", route)
	claim := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 1, Owner: recoveryOwner(p), Uplink: "eth0", CreatedAt: p.PreparedAtUTC.Add(-time.Second), HostPolicySHA256: strings.Repeat("d", 64), NamespacePolicySHA256: strings.Repeat("e", 64), HostIfIndex: 12}
	inventoryJSON(t, root, "persistent-network/"+id+".intent.json", poolBase(claim))
	inventoryJSON(t, root, "persistent-network/"+id+".active.json", claim)
	raw, _ := json.Marshal(claim)
	hash := sha256.Sum256(raw)
	p.NetworkMode = derived.PersistentNetworkMode
	p.ProfileSHA256 = profileHash(derived)
	p.NetworkClaimSHA256 = hex.EncodeToString(hash[:])
	inventoryJSON(t, root, base+"persistent-ownership/"+id+".prepared.json", p)
	var launched LaunchedOwnership
	read(base+"persistent-ownership/"+id+".launched.json", &launched)
	launched.PreparedSHA256, _ = p.SHA256()
	inventoryJSON(t, root, base+"persistent-ownership/"+id+".launched.json", launched)
	for _, phase := range []string{"intent", "started"} {
		name := base + "persistent/" + id + "." + phase + ".json"
		var status PersistentStatus
		read(name, &status)
		status.NetworkMode = derived.PersistentNetworkMode
		status.ProfileSHA256 = p.ProfileSHA256
		if phase == "started" {
			status.Evidence.Network = networkPassedFixture()
		}
		inventoryJSON(t, root, name, status)
	}
	for _, name := range []string{filepath.Join(root, "fleet"), filepath.Join(root, "fleet", id), filepath.Join(root, "persistent-network"), filepath.Join(root, "persistent-network", id+".intent.json"), filepath.Join(root, "persistent-network", id+".active.json")} {
		if e := os.Chown(name, 0, gid); e != nil {
			t.Fatal(e)
		}
	}
	q.Root.Components[len(q.Root.Components)-1] = inventoryComponent(t, root)
	first, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	second, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || first.SHA256() != second.SHA256() {
		t.Fatal("network observation changed", e)
	}
	count := 0
	for _, n := range first.Nodes {
		if n.Kind == "network" {
			count++
		}
	}
	if count != 2 {
		t.Fatal("network records missing", count)
	}
	if gid == 61002 {
		file := filepath.Join(root, "persistent-network", id+".active.json")
		if e := os.Chown(file, 0, 0); e != nil {
			t.Fatal(e)
		}
		if _, e := InspectRecoveryInventory(context.Background(), q); e == nil {
			t.Fatal("mixed captured network group accepted")
		}
		if e := os.Chown(file, 0, gid); e != nil {
			t.Fatal(e)
		}
	}
	claim.Owner = strings.Repeat("f", 64)
	inventoryJSON(t, root, "persistent-network/"+id+".active.json", claim)
	if _, e = InspectRecoveryInventory(context.Background(), q); e == nil {
		t.Fatal("substituted claim accepted")
	}
}

func TestRetainedNetworkSnapshotBindings(t *testing.T) {
	for _, mode := range []string{"active", "released", "missing_intent", "missing_active", "foreign_owner", "foreign_hash", "qualification", "staged", "release_drift", "route_missing", "noncanonical", "no_nic"} {
		t.Run(mode, func(t *testing.T) {
			id, ownerID := strings.Repeat("a", 32), strings.Repeat("b", 32)
			at := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
			p := PersistentOwnership{OperationID: id, NetworkMode: "restricted_ipv4_egress", BootID: "old-boot", Helper: ProcessIdentity{2000000100, 1000}, PreparedAtUTC: at.Add(time.Second)}
			claim := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 1, Owner: recoveryOwner(p), Uplink: "eth0", CreatedAt: at, HostPolicySHA256: strings.Repeat("c", 64), NamespacePolicySHA256: strings.Repeat("d", 64), HostIfIndex: 12}
			if mode == "foreign_owner" {
				claim.Owner = strings.Repeat("f", 64)
			}
			if mode == "qualification" {
				claim.Namespace = "ac-qualification-" + id
			}
			s := recoveryInventorySnapshot{files: map[string]*recoveryInventoryFile{}, dirs: map[string]RecoveryRootComponent{"persistent-network": {UID: 0, GID: 0, Mode: 0700}}}
			put := func(phase string, c poolClaim) string {
				raw, _ := json.Marshal(c)
				if mode == "noncanonical" {
					raw = append(raw, '\n')
				}
				h := sha256.Sum256(raw)
				digest := hex.EncodeToString(h[:])
				s.files["persistent-network/"+id+"."+phase+".json"] = &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{UID: 0, GID: 0, Mode: 0600, Size: int64(len(raw)), ContentSHA256: digest}}
				return digest
			}
			if mode != "missing_intent" {
				put("intent", poolBase(claim))
			}
			if mode != "missing_active" {
				p.NetworkClaimSHA256 = put("active", claim)
			}
			if mode == "released" || mode == "release_drift" {
				r := claim
				if mode == "release_drift" {
					r.HostIfIndex++
				}
				put("released", r)
			}
			if mode == "staged" {
				put("staged", claim)
			}
			if mode == "foreign_hash" {
				p.NetworkClaimSHA256 = strings.Repeat("e", 64)
			}
			if mode == "no_nic" {
				p.NetworkMode = "isolated_no_nic"
			}
			routes := map[string]RecoveryFleetRoute{id: {Owner: ownerID, NetworkMode: "restricted_ipv4_egress"}}
			if mode == "route_missing" {
				delete(routes, id)
			}
			err := s.inspectRetainedNetwork(RecoveryOwnerProfile{OwnerOperationID: ownerID}, map[string]PersistentOwnership{id: p}, routes)
			want := mode == "active" || mode == "released"
			if (err == nil) != want {
				t.Fatalf("success=%v error=%v", want, err)
			}
			if want {
				for _, file := range s.files {
					if !file.used || file.node.Kind != "network" || file.node.OwnerOperationID != ownerID {
						t.Fatal("network record omitted")
					}
				}
			}
		})
	}
}

func TestRebootInventoryRetainedOrdinaryNetwork(t *testing.T) {
	t.Run("root_group", func(t *testing.T) { inventoryOrdinaryNetworkGroup(t, 0) })
	t.Run("historical_service_group", func(t *testing.T) {
		if os.Getegid() != 0 {
			t.Skip("requires root inspector group zero")
		}
		inventoryOrdinaryNetworkGroup(t, 61002)
	})
}

// A tenant network prune's states (design §3.2) in a real retained root:
// the inventory accepts each one with the same prepared binding, binds the
// tombstone as an owner-private network node, and an owner whose allocation
// is only tombstoned is inside the reboot collection scope (design R15).
func TestRebootInventoryRetainedTenantNetworkTombstone(t *testing.T) {
	for _, state := range []string{"T0", "T1", "T2", "T3", "T4"} {
		t.Run(state, func(t *testing.T) {
			q, add := inventoryFixture(t)
			id := strings.Repeat("a", 32)
			p := add(id, id, 65536)
			project, machine := strings.Repeat("b", 32), strings.Repeat("c", 32)
			q.Owners = []RecoveryOwnerClaim{{id, project, machine}}
			root := q.FleetProfile.Workspace
			base := "fleet/" + id + "/"
			read := func(name string, out any) {
				raw, e := os.ReadFile(filepath.Join(root, name))
				if e != nil {
					t.Fatal(e)
				}
				if e = json.Unmarshal(raw, out); e != nil {
					t.Fatal(e)
				}
			}
			derived := q.FleetProfile
			derived.Workspace = filepath.Join(root, "fleet", id)
			derived.UID, derived.GID = 65536, 65536
			derived.PersistentNetworkMode = "restricted_ipv4_egress"
			var route fleetEntry
			read("fleet/"+id+".json", &route)
			route.NetworkMode = derived.PersistentNetworkMode
			inventoryJSON(t, root, "fleet/"+id+".json", route)
			claim := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 1, Owner: recoveryOwner(p), Uplink: "eth0", CreatedAt: p.PreparedAtUTC.Add(-time.Second), HostPolicySHA256: strings.Repeat("d", 64), NamespacePolicySHA256: strings.Repeat("e", 64), HostIfIndex: 12}
			pool := map[string]poolClaim{"intent": poolBase(claim), "active": claim, "released": claim}
			for phase, c := range pool {
				inventoryJSON(t, root, "persistent-network/"+id+"."+phase+".json", c)
			}
			raw, _ := json.Marshal(claim)
			hash := sha256.Sum256(raw)
			p.NetworkMode = derived.PersistentNetworkMode
			p.ProfileSHA256 = profileHash(derived)
			p.NetworkClaimSHA256 = hex.EncodeToString(hash[:])
			inventoryJSON(t, root, base+"persistent-ownership/"+id+".prepared.json", p)
			var launched LaunchedOwnership
			read(base+"persistent-ownership/"+id+".launched.json", &launched)
			launched.PreparedSHA256, _ = p.SHA256()
			inventoryJSON(t, root, base+"persistent-ownership/"+id+".launched.json", launched)
			for _, phase := range []string{"intent", "started"} {
				name := base + "persistent/" + id + "." + phase + ".json"
				var status PersistentStatus
				read(name, &status)
				status.NetworkMode = derived.PersistentNetworkMode
				status.ProfileSHA256 = p.ProfileSHA256
				if phase == "started" {
					status.Evidence.Network = networkPassedFixture()
				}
				inventoryJSON(t, root, name, status)
			}
			tomb := base + tenantNetworkReleasedFamily + "/" + id + ".json"
			if state != "T0" {
				if e := os.Mkdir(filepath.Join(root, base, tenantNetworkReleasedFamily), 0700); e != nil {
					t.Fatal(e)
				}
				inventoryJSON(t, root, tomb, claim)
			}
			remove := map[string][]string{"T2": {"intent"}, "T3": {"intent", "active"}, "T4": {"intent", "active", "released"}}[state]
			for _, phase := range remove {
				if e := os.Remove(filepath.Join(root, "persistent-network", id+"."+phase+".json")); e != nil {
					t.Fatal(e)
				}
			}
			for _, name := range []string{"fleet", "fleet/" + id, "persistent-network"} {
				if e := os.Chown(filepath.Join(root, name), 0, 0); e != nil {
					t.Fatal(e)
				}
			}
			q.Root.Components[len(q.Root.Components)-1] = inventoryComponent(t, root)
			g, e := InspectRecoveryInventory(context.Background(), q)
			if e != nil {
				t.Fatal(e)
			}
			pooled, tombstones := 0, 0
			for _, n := range g.Nodes {
				if n.Kind == "network" && strings.HasPrefix(n.Path, "persistent-network/") {
					pooled++
				}
				if n.Path == tomb {
					if n.Kind != "network" || n.OwnerOperationID != id {
						t.Fatalf("tombstone node %+v", n)
					}
					tombstones++
				}
			}
			if pooled != 3-len(remove) || tombstones != map[bool]int{true: 0, false: 1}[state == "T0"] {
				t.Fatalf("network nodes: pool %d tombstone %d", pooled, tombstones)
			}
			// Only an owner with no shared-directory node is collectable.
			if got := RebootCollectionOwnerSubgraphSHA256(g, project, machine); (got != "") != (state == "T4") {
				t.Fatalf("collection scope %q in %s", got, state)
			}
			// A tombstone that differs from the bound claim refuses.
			if state != "T0" {
				changed := claim
				changed.HostIfIndex++
				inventoryJSON(t, root, tomb, changed)
				if _, e = InspectRecoveryInventory(context.Background(), q); e == nil {
					t.Fatal("substituted tombstone accepted")
				}
			}
		})
	}
}

// A tombstoned (T4) restricted route that fleet route retention retired (T2
// of fleet-route-retention.md §3.3): the tombstone's Route edge names the
// retired copy, never the vanished live path (K8, §5). With the live route
// the edge names fleet/<id>.json, and a retired route whose allocation still
// has a pool record refuses (K8).
func TestRetainedNetworkTombstoneEdgeFollowsRetiredRoute(t *testing.T) {
	for _, mode := range []string{"live", "copy", "retired", "retired_with_pool_record", "copy_with_pool_record"} {
		t.Run(mode, func(t *testing.T) {
			id, ownerID := strings.Repeat("a", 32), strings.Repeat("b", 32)
			at := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
			p := PersistentOwnership{OperationID: id, NetworkMode: "restricted_ipv4_egress", BootID: "old-boot", Helper: ProcessIdentity{2000000100, 1000}, PreparedAtUTC: at.Add(time.Second)}
			claim := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 1, Owner: recoveryOwner(p), Uplink: "eth0", CreatedAt: at, HostPolicySHA256: strings.Repeat("c", 64), NamespacePolicySHA256: strings.Repeat("d", 64), HostIfIndex: 12}
			s := recoveryInventorySnapshot{files: map[string]*recoveryInventoryFile{}, dirs: map[string]RecoveryRootComponent{"persistent-network": {UID: 0, GID: 0, Mode: 0700}}}
			put := func(name string, raw []byte) string {
				h := sha256.Sum256(raw)
				digest := hex.EncodeToString(h[:])
				s.files[name] = &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{Path: name, UID: 0, GID: 0, Mode: 0600, Size: int64(len(raw)), ContentSHA256: digest}}
				return digest
			}
			raw, _ := json.Marshal(claim)
			tomb := tenantNetworkTombstonePath(ownerID, id)
			p.NetworkClaimSHA256 = put(tomb, raw)
			s.dirs["fleet/"+ownerID+"/"+tenantNetworkReleasedFamily] = RecoveryRootComponent{UID: 0, GID: 0, Mode: 0700}
			if strings.HasSuffix(mode, "_with_pool_record") {
				put("persistent-network/"+id+".released.json", raw)
			}
			route := RecoveryFleetRoute{Version: 1, Owner: ownerID, OperationID: id, CommandSHA256: strings.Repeat("e", 64), NetworkMode: "restricted_ipv4_egress", ProfileSHA256: strings.Repeat("f", 64)}
			routes := map[string]RecoveryFleetRoute{}
			live, retired := "fleet/"+id+".json", "fleet/"+ownerID+"/"+fleetRetiredRouteFamily+"/"+id+".json"
			want := retired
			if mode == "live" {
				routes[id] = route
				want = live
			} else {
				canonical, _ := json.Marshal(fleetEntry(route))
				put(retired, canonical)
				if strings.HasPrefix(mode, "copy") {
					put(live, canonical)
					routes[id] = route
					want = live
				}
			}
			claims := map[string]RecoveryOwnerClaim{ownerID: {OwnerOperationID: ownerID}}
			err := s.consumeRetiredRoutes(claims, route.ProfileSHA256, routes)
			if strings.HasSuffix(mode, "_with_pool_record") {
				if err == nil {
					t.Fatal("retired route with a pool record accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = s.inspectRetainedNetwork(RecoveryOwnerProfile{OwnerOperationID: ownerID}, map[string]PersistentOwnership{id: p}, routes); err != nil {
				t.Fatal(err)
			}
			var to []string
			for _, e := range s.edges {
				if e.From == tomb {
					to = append(to, e.To)
				}
				if mode == "retired" && e.To == live {
					t.Fatalf("edge %s -> %s names the vanished live route", e.From, e.To)
				}
			}
			if len(to) != 1 || to[0] != want {
				t.Fatalf("tombstone edges %v, want [%s]", to, want)
			}
			if !s.files[tomb].used || s.files[tomb].node.Kind != "network" {
				t.Fatal("tombstone not consumed as a network node")
			}
		})
	}
}
