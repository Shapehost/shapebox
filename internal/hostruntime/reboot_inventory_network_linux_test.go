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
