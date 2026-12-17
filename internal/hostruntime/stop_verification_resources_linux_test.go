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

func TestStopVerificationResources(t *testing.T) {
	requireRoot(t, "private stop network fixtures")
	requirePoolTransactionLock(t)
	for _, change := range []string{"released", "late_claim", "isolated_collision", "isolated_empty_pool", "helper", "cgroup_name", "netns_name", "netns_reused", "link_reused", "missing_intent", "missing_release", "changed_claim", "foreign_workspace", "unreleased", "unexpected_network", "wrong_table", "canceled"} {
		t.Run(change, func(t *testing.T) {
			a, _ := stopBindingFixture(t)
			s := a.session
			k := newPoolKernel()
			workspace := privatePoolWorkspace(t)
			n, err := NewPersistentNetwork(workspace, s.id, s.namespace)
			ownershipMust(t, err)
			n.net.executor = k.run
			s.network = n
			s.p.networkWorkspace = workspace
			s.ownership.NetworkMode = "restricted_ipv4_egress"
			n.allocated, n.active, n.released = true, true, true
			n.claim.Owner = recoveryOwner(s.ownership)
			n.claim.CreatedAt = s.ownership.PreparedAtUTC.Add(-time.Second)
			if change == "late_claim" {
				n.claim.CreatedAt = s.ownership.PreparedAtUTC.Add(time.Second)
			}
			n.claim.Slot = 1
			n.claim.Uplink = "eth0"
			n.claim.HostPolicySHA256 = strings.Repeat("a", 64)
			n.claim.NamespacePolicySHA256 = strings.Repeat("b", 64)
			n.claim.HostIfIndex = 7
			raw, err := json.Marshal(n.claim)
			ownershipMust(t, err)
			s.ownership.NetworkClaimSHA256 = generationDigest(raw)
			ownershipMust(t, writePool(workspace, ".intent.json", poolBase(n.claim)))
			ownershipMust(t, writePool(workspace, ".active.json", n.claim))
			ownershipMust(t, writePool(workspace, ".released.json", n.claim))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch change {
			case "isolated_collision", "isolated_empty_pool":
				s.ownership.NetworkMode = "isolated_no_nic"
				s.ownership.NetworkClaimSHA256 = ""
				s.network = nil
				if change == "isolated_empty_pool" {
					s.p.networkWorkspace = privatePoolWorkspace(t)
				}
			case "helper":
				s.ownership.Helper.StartTicks++
			case "cgroup_name":
				s.cg += "x"
			case "netns_name":
				s.ns += "x"
			case "netns_reused":
				k.addNamespace(s.namespace)
			case "link_reused":
				k.links[""][n.net.outer] = poolLink{Name: n.net.outer, Index: 9}
			case "missing_intent":
				ownershipMust(t, os.Remove(filepath.Join(workspace, "persistent-network", s.id+".intent.json")))
			case "missing_release":
				ownershipMust(t, os.Remove(filepath.Join(workspace, "persistent-network", s.id+".released.json")))
			case "changed_claim":
				s.ownership.NetworkClaimSHA256 = strings.Repeat("e", 64)
			case "foreign_workspace":
				s.p.networkWorkspace = privatePoolWorkspace(t)
			case "unreleased":
				n.released = false
			case "unexpected_network":
				s.ownership.NetworkMode = "isolated_no_nic"
				s.ownership.NetworkClaimSHA256 = ""
			case "wrong_table":
				n.net.table += "x"
			case "canceled":
				cancel()
			}
			if got := s.stopResourcesAbsent(ctx); got != (change == "released" || change == "isolated_empty_pool") {
				t.Fatalf("resources absent = %t", got)
			}
			if change == "netns_reused" && k.links[s.namespace] == nil {
				t.Fatal("removed reused namespace")
			}
			if change == "link_reused" && k.links[""][n.net.outer].Index != 9 {
				t.Fatal("removed reused link")
			}
		})
	}
}
