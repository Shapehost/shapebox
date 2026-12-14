//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// restoreNetworkCase is one captured pool (CKP-06 N1): claims by ID and
// phase, the owner's prepared runtimes and the routes.
type restoreNetworkCase struct {
	owner    string
	claims   map[string]map[string]poolClaim
	prepared map[string]PersistentOwnership
	routes   map[string]RecoveryFleetRoute
}

// restoreStageClaim is a staged claim of the shape SetupForRestore records:
// the base claim plus the namespace, link and policy identities.
func restoreStageClaim(id string, slot int, p PersistentOwnership) poolClaim {
	return poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: slot, Owner: recoveryOwner(p), Uplink: "eth0", CreatedAt: p.PreparedAtUTC.Add(-time.Second), HostPolicySHA256: strings.Repeat("c", 64), NamespacePolicySHA256: strings.Repeat("d", 64), HostIfIndex: 12, InnerIfIndex: 2, TapIfIndex: 3, NamespaceDevice: 1, NamespaceInode: 901, TapMAC: "02:00:00:00:00:01"}
}

// newRestoreNetworkCase is one owner with one restore pool set of the given
// phases, each the record the restore writer leaves, and its prepared
// runtime bound to the staged claim's digest.
func newRestoreNetworkCase(phases ...string) (*restoreNetworkCase, string) {
	owner, id := strings.Repeat("b", 32), strings.Repeat("a", 32)
	at := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	p := PersistentOwnership{OperationID: id, NetworkMode: "restricted_ipv4_egress", BootID: "old-boot", Helper: ProcessIdentity{2000000100, 1000}, PreparedAtUTC: at}
	staged := restoreStageClaim(id, 1, p)
	raw, _ := json.Marshal(staged)
	p.NetworkClaimSHA256 = generationDigest(raw)
	c := &restoreNetworkCase{owner: owner, claims: map[string]map[string]poolClaim{id: {}}, prepared: map[string]PersistentOwnership{id: p}, routes: map[string]RecoveryFleetRoute{id: {Owner: owner, NetworkMode: "restricted_ipv4_egress"}}}
	for _, phase := range phases {
		v := staged
		if phase == "intent" {
			v = poolBase(staged)
		}
		c.claims[id][phase] = v
	}
	return c, id
}

func (c *restoreNetworkCase) snapshot() *recoveryInventorySnapshot {
	s := &recoveryInventorySnapshot{files: map[string]*recoveryInventoryFile{}, dirs: map[string]RecoveryRootComponent{"persistent-network": {UID: 0, GID: 0, Mode: 0700}}}
	for id, phases := range c.claims {
		for phase, claim := range phases {
			raw, _ := json.Marshal(claim)
			s.files[restorePoolPath(id, phase)] = &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{UID: 0, GID: 0, Mode: 0600, Size: int64(len(raw)), ContentSHA256: generationDigest(raw)}}
		}
	}
	return s
}

func (c *restoreNetworkCase) inspect() (*recoveryInventorySnapshot, error) {
	s := c.snapshot()
	return s, s.inspectRetainedNetwork(RecoveryOwnerProfile{OwnerOperationID: c.owner}, c.prepared, c.routes)
}

func restoreRefusal(t *testing.T, err error, reason, path string) {
	t.Helper()
	var refusal *RecoveryInventoryRefusal
	if !errors.As(err, &refusal) || refusal.Reason != reason || refusal.Path != path {
		t.Fatalf("refusal %v, want %s at %s", err, reason, path)
	}
}

// Every subset of the five pool phases that holds a staged or
// activation-intent record is classified, and the classification agrees with
// the live pool reader (readPoolRecordBytes, which the service-install drain
// verifier uses): a set the live reader refuses refuses restore_network_record,
// and a set it accepts is unfinished without its active record and unbound with
// it. No restore set is accepted.
func TestRebootInventoryRestoreNetworkForms(t *testing.T) {
	writerStates := map[string]string{
		"intent,staged":                                   RecoveryRefusalUnfinishedRestoreNetwork,
		"intent,staged,activation-intent":                 RecoveryRefusalUnfinishedRestoreNetwork,
		"intent,staged,released":                          RecoveryRefusalUnfinishedRestoreNetwork,
		"intent,staged,activation-intent,released":        RecoveryRefusalUnfinishedRestoreNetwork,
		"intent,staged,activation-intent,active":          RecoveryRefusalUnboundRestoreNetwork,
		"intent,staged,activation-intent,active,released": RecoveryRefusalUnboundRestoreNetwork,
	}
	seen := 0
	for mask := 1; mask < 1<<len(restorePoolPhases); mask++ {
		var phases []string
		for i, phase := range restorePoolPhases {
			if mask&(1<<i) != 0 {
				phases = append(phases, phase)
			}
		}
		name := strings.Join(phases, ",")
		c, id := newRestoreNetworkCase(phases...)
		if !restorePoolSet(c.claims[id]) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			s, err := c.inspect()
			want, writer := writerStates[name]
			switch {
			case !writer:
				// Every record holds the writer's value, so the first
				// broken record in writer order is a missing
				// predecessor: without the intent the latest record,
				// without the staged claim its activation intent,
				// otherwise the active record without its activation
				// intent.
				_, intent := c.claims[id]["intent"]
				_, staged := c.claims[id]["staged"]
				at := "active"
				switch {
				case !intent:
					at = phases[len(phases)-1]
				case !staged:
					at = "activation-intent"
				}
				restoreRefusal(t, err, RecoveryRefusalRestoreNetworkRecord, restorePoolPath(id, at))
			case want == RecoveryRefusalUnboundRestoreNetwork:
				restoreRefusal(t, err, want, restorePoolPath(id, "active"))
			default:
				restoreRefusal(t, err, want, restorePoolPath(id, phases[len(phases)-1]))
			}
			for name, file := range s.files {
				if file.used {
					t.Fatalf("%s bound", name)
				}
			}
			// Parity with the live pool reader on the writer's own files.
			dir := privatePoolWorkspace(t)
			for phase, claim := range c.claims[id] {
				if e := writePool(dir, "."+phase+".json", claim); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := readPool(dir); (e == nil) != writer {
				t.Fatalf("live reader %v, inventory writer state %v", e, writer)
			}
		})
		seen++
	}
	if seen != 24 {
		t.Fatalf("%d restore sets", seen)
	}
}

// Tampered restore sets refuse restore_network_record at the record that
// breaks the writer's rule.
func TestRebootInventoryRestoreNetworkRecordRules(t *testing.T) {
	full := []string{"intent", "staged", "activation-intent", "active", "released"}
	cases := []struct {
		name, phase string
		change      func(*poolClaim)
	}{
		{"intent_with_stage_identity", "intent", func(c *poolClaim) { c.TapIfIndex = 3 }},
		{"intent_namespace", "intent", nil},
		{"staged_slot", "staged", func(c *poolClaim) { c.Slot = 2 }},
		{"staged_owner", "staged", func(c *poolClaim) { c.Owner = strings.Repeat("f", 64) }},
		{"staged_no_namespace_inode", "staged", func(c *poolClaim) { c.NamespaceInode = 0 }},
		{"staged_no_namespace_device", "staged", func(c *poolClaim) { c.NamespaceDevice = 0 }},
		{"staged_no_host_link", "staged", func(c *poolClaim) { c.HostIfIndex = 0 }},
		{"staged_no_inner_link", "staged", func(c *poolClaim) { c.InnerIfIndex = 0 }},
		{"staged_no_tap", "staged", func(c *poolClaim) { c.TapIfIndex = 0 }},
		{"staged_tap_is_inner", "staged", func(c *poolClaim) { c.TapIfIndex = c.InnerIfIndex }},
		{"staged_no_host_policy", "staged", func(c *poolClaim) { c.HostPolicySHA256 = "" }},
		{"staged_no_namespace_policy", "staged", func(c *poolClaim) { c.NamespacePolicySHA256 = "" }},
		{"activation_mac", "activation-intent", func(c *poolClaim) { c.TapMAC = "02:00:00:00:00:02" }},
		{"active_tap", "active", func(c *poolClaim) { c.TapIfIndex = 4 }},
		{"released_policy", "released", func(c *poolClaim) { c.HostPolicySHA256 = strings.Repeat("e", 64) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, id := newRestoreNetworkCase(full...)
			if tc.change == nil {
				// A qualification namespace: qualification claims never
				// stage. Every record carries it, as the writer would.
				for phase, claim := range c.claims[id] {
					claim.Namespace = "ac-qualification-" + id
					c.claims[id][phase] = claim
				}
			} else {
				claim := c.claims[id][tc.phase]
				tc.change(&claim)
				c.claims[id][tc.phase] = claim
			}
			_, err := c.inspect()
			restoreRefusal(t, err, RecoveryRefusalRestoreNetworkRecord, restorePoolPath(id, tc.phase))
		})
	}
}

// Record names that no pool writer leaves still fail closed beside a restore
// set: N1 admits exactly the staged and activation-intent names.
func TestRebootInventoryRestoreNetworkUnknownPhase(t *testing.T) {
	for _, phase := range []string{"activation_intent", "activationintent", "Staged", "stage", "staged-intent", "activation-active", "aborted", "restore"} {
		t.Run(phase, func(t *testing.T) {
			c, id := newRestoreNetworkCase("intent", "staged", "activation-intent", "active")
			c.claims[id][phase] = c.claims[id]["staged"]
			if _, err := c.inspect(); err == nil || err.Error() != "retained inventory unsupported retained network phase" {
				t.Fatalf("refusal %v", err)
			}
		})
	}
}

// A complete restore set binds to its owner's prepared runtime by the staged
// claim digest, its owner and its creation time, and its route must be a
// restricted route. A set of another owner is left to that owner's pass, and
// so (CKP-106) is another owner's released, unfinished set, which that
// owner's receipt may close; an unreleased one still refuses here.
func TestRebootInventoryRestoreNetworkBinding(t *testing.T) {
	full := []string{"intent", "staged", "activation-intent", "active", "released"}
	for _, mode := range []string{"bound", "no_prepared", "foreign_digest", "active_digest", "foreign_helper", "late_claim", "no_nic_prepared", "no_route", "unrestricted_route", "other_owner", "unfinished_no_route", "other_owner_abandoned", "other_owner_unfinished"} {
		t.Run(mode, func(t *testing.T) {
			phases := full
			switch mode {
			case "unfinished_no_route", "other_owner_unfinished":
				phases = full[:2]
			case "other_owner_abandoned":
				phases = []string{"intent", "staged", "released"}
			}
			c, id := newRestoreNetworkCase(phases...)
			p := c.prepared[id]
			switch mode {
			case "no_prepared":
				delete(c.prepared, id)
			case "foreign_digest":
				p.NetworkClaimSHA256 = strings.Repeat("e", 64)
			case "active_digest":
				// The base claim's digest (the intent record), not
				// the staged claim's.
				raw, _ := json.Marshal(poolBase(c.claims[id]["staged"]))
				p.NetworkClaimSHA256 = generationDigest(raw)
			case "foreign_helper":
				p.Helper.StartTicks++
			case "late_claim":
				p.PreparedAtUTC = c.claims[id]["staged"].CreatedAt.Add(-time.Second)
			case "no_nic_prepared":
				p.NetworkMode = "isolated_no_nic"
			case "no_route", "unfinished_no_route":
				delete(c.routes, id)
			case "unrestricted_route":
				c.routes[id] = RecoveryFleetRoute{Owner: c.owner, NetworkMode: "isolated_no_nic"}
			case "other_owner", "other_owner_abandoned", "other_owner_unfinished":
				c.routes[id] = RecoveryFleetRoute{Owner: strings.Repeat("e", 32), NetworkMode: "restricted_ipv4_egress"}
				delete(c.prepared, id)
			}
			if _, ok := c.prepared[id]; ok {
				c.prepared[id] = p
			}
			s, err := c.inspect()
			switch mode {
			case "bound":
				restoreRefusal(t, err, RecoveryRefusalUnboundRestoreNetwork, restorePoolPath(id, "active"))
			case "other_owner_unfinished":
				restoreRefusal(t, err, RecoveryRefusalUnfinishedRestoreNetwork, restorePoolPath(id, "staged"))
			case "other_owner", "other_owner_abandoned":
				if err != nil {
					t.Fatal(err)
				}
				for name, file := range s.files {
					if file.used {
						t.Fatalf("%s bound by another owner's pass", name)
					}
				}
			case "no_route", "unrestricted_route", "unfinished_no_route":
				if err == nil || err.Error() != "retained inventory network route missing" {
					t.Fatalf("refusal %v", err)
				}
			default:
				if err == nil || err.Error() != "retained inventory network prepared provenance" {
					t.Fatalf("refusal %v", err)
				}
			}
		})
	}
}

// addOrdinaryNetworkSet adds an ordinary (active-shaped) pool set of c's
// owner, bound to its prepared runtime by the active digest.
func addOrdinaryNetworkSet(c *restoreNetworkCase, id string, slot int, released bool) {
	p := PersistentOwnership{OperationID: id, NetworkMode: "restricted_ipv4_egress", BootID: "old-boot", Helper: ProcessIdentity{2000000100, 1000}, PreparedAtUTC: time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)}
	claim := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: slot, Owner: recoveryOwner(p), Uplink: "eth0", CreatedAt: p.PreparedAtUTC.Add(-time.Second), HostPolicySHA256: strings.Repeat("c", 64), NamespacePolicySHA256: strings.Repeat("d", 64), HostIfIndex: 13}
	raw, _ := json.Marshal(claim)
	p.NetworkClaimSHA256 = generationDigest(raw)
	c.claims[id] = map[string]poolClaim{"intent": poolBase(claim), "active": claim}
	if released {
		c.claims[id]["released"] = claim
	}
	c.prepared[id] = p
	c.routes[id] = RecoveryFleetRoute{Owner: c.owner, NetworkMode: "restricted_ipv4_egress"}
}

// addRestoreNetworkSet adds a second restore pool set of c's owner, of the
// given phases, bound to its prepared runtime by the staged claim digest.
func addRestoreNetworkSet(c *restoreNetworkCase, from, id string, slot int, phases ...string) {
	p := c.prepared[from]
	p.OperationID = id
	staged := restoreStageClaim(id, slot, p)
	raw, _ := json.Marshal(staged)
	p.NetworkClaimSHA256 = generationDigest(raw)
	c.prepared[id] = p
	c.routes[id] = RecoveryFleetRoute{Owner: c.owner, NetworkMode: "restricted_ipv4_egress"}
	c.claims[id] = map[string]poolClaim{}
	for _, phase := range phases {
		v := staged
		if phase == "intent" {
			v = poolBase(staged)
		}
		c.claims[id][phase] = v
	}
}

// An unreleased restore claim holds its slot and host link name against
// every other unreleased claim; a released one holds neither. The unbound
// refusal comes only after every other pool rule passed, and names the
// smallest unbound ID.
func TestRebootInventoryRestoreNetworkPoolRules(t *testing.T) {
	full := []string{"intent", "staged", "activation-intent", "active", "released"}
	ordinary := addOrdinaryNetworkSet
	other := strings.Repeat("c", 32)
	t.Run("slot_collision", func(t *testing.T) {
		// Map order decides which set is read first; both orders must
		// refuse.
		for range 16 {
			c, _ := newRestoreNetworkCase(full[:4]...)
			ordinary(c, other, 1, false)
			if _, err := c.inspect(); err == nil || err.Error() != "retained inventory network allocation collision" {
				t.Fatalf("refusal %v", err)
			}
		}
	})
	t.Run("link_collision", func(t *testing.T) {
		// Map order decides which set is read first; both orders must
		// refuse.
		for range 16 {
			c, _ := newRestoreNetworkCase(full[:4]...)
			ordinary(c, strings.Repeat("a", 10)+strings.Repeat("c", 22), 2, false)
			if _, err := c.inspect(); err == nil || err.Error() != "retained inventory network allocation collision" {
				t.Fatalf("refusal %v", err)
			}
		}
	})
	t.Run("unfinished_holds_slot", func(t *testing.T) {
		// Map order decides which set is read first; both orders must
		// refuse.
		for range 16 {
			c, _ := newRestoreNetworkCase(full[:2]...)
			ordinary(c, other, 1, false)
			if _, err := c.inspect(); err == nil || err.Error() != "retained inventory network allocation collision" {
				t.Fatalf("refusal %v", err)
			}
		}
	})
	// Two unreleased restore sets: whichever map order reads first, the
	// second is checked by the restore form's own collision rule, so these
	// cases decide its slot and link checks without depending on map order.
	t.Run("restore_slot_collision", func(t *testing.T) {
		c, id := newRestoreNetworkCase(full[:4]...)
		addRestoreNetworkSet(c, id, other, 1, full[:2]...)
		if _, err := c.inspect(); err == nil || err.Error() != "retained inventory network allocation collision" {
			t.Fatalf("refusal %v", err)
		}
	})
	t.Run("restore_link_collision", func(t *testing.T) {
		c, id := newRestoreNetworkCase(full[:4]...)
		addRestoreNetworkSet(c, id, strings.Repeat("a", 10)+strings.Repeat("c", 22), 2, full[:2]...)
		if _, err := c.inspect(); err == nil || err.Error() != "retained inventory network allocation collision" {
			t.Fatalf("refusal %v", err)
		}
	})
	t.Run("released_restores_hold_no_slot", func(t *testing.T) {
		c, id := newRestoreNetworkCase(full...)
		addRestoreNetworkSet(c, id, strings.Repeat("a", 10)+strings.Repeat("c", 22), 1, "intent", "staged", "released")
		_, err := c.inspect()
		restoreRefusal(t, err, RecoveryRefusalUnfinishedRestoreNetwork, restorePoolPath(strings.Repeat("a", 10)+strings.Repeat("c", 22), "released"))
	})
	t.Run("released_holds_no_slot", func(t *testing.T) {
		c, id := newRestoreNetworkCase(full...)
		ordinary(c, other, 1, false)
		_, err := c.inspect()
		restoreRefusal(t, err, RecoveryRefusalUnboundRestoreNetwork, restorePoolPath(id, "active"))
	})
	t.Run("other_rule_first", func(t *testing.T) {
		c, _ := newRestoreNetworkCase(full...)
		ordinary(c, other, 2, true)
		delete(c.routes, other)
		if _, err := c.inspect(); err == nil || err.Error() != "retained inventory network route missing" {
			t.Fatalf("refusal %v", err)
		}
	})
	t.Run("absent_claim_first", func(t *testing.T) {
		c, _ := newRestoreNetworkCase(full...)
		ordinary(c, other, 2, true)
		delete(c.claims, other)
		if _, err := c.inspect(); err == nil || err.Error() != "retained inventory prepared network claim absent" {
			t.Fatalf("refusal %v", err)
		}
	})
	t.Run("unfinished_before_unbound", func(t *testing.T) {
		for range 8 {
			c, id := newRestoreNetworkCase(full[:2]...)
			second := strings.Repeat("9", 32)
			p := c.prepared[id]
			p.OperationID = second
			staged := restoreStageClaim(second, 2, p)
			raw, _ := json.Marshal(staged)
			p.NetworkClaimSHA256 = generationDigest(raw)
			c.prepared[second] = p
			c.routes[second] = RecoveryFleetRoute{Owner: c.owner, NetworkMode: "restricted_ipv4_egress"}
			c.claims[second] = map[string]poolClaim{"intent": poolBase(staged), "staged": staged, "activation-intent": staged, "active": staged}
			_, err := c.inspect()
			restoreRefusal(t, err, RecoveryRefusalUnfinishedRestoreNetwork, restorePoolPath(id, "staged"))
		}
	})
	t.Run("smallest_unbound", func(t *testing.T) {
		for range 8 {
			c, id := newRestoreNetworkCase(full...)
			second := strings.Repeat("9", 32)
			p := c.prepared[id]
			p.OperationID = second
			staged := restoreStageClaim(second, 2, p)
			raw, _ := json.Marshal(staged)
			p.NetworkClaimSHA256 = generationDigest(raw)
			c.prepared[second] = p
			c.routes[second] = RecoveryFleetRoute{Owner: c.owner, NetworkMode: "restricted_ipv4_egress"}
			c.claims[second] = map[string]poolClaim{}
			for _, phase := range full {
				v := staged
				if phase == "intent" {
					v = poolBase(staged)
				}
				c.claims[second][phase] = v
			}
			_, err := c.inspect()
			restoreRefusal(t, err, RecoveryRefusalUnboundRestoreNetwork, restorePoolPath(second, "active"))
		}
	})
}

// The real restore writer's states (SetupForRestore, ActivateForRestore,
// Close, over the fake kernel the pool tests use), captured after each step:
// each is the form the inventory names, and the live pool reader accepts it.
func TestRebootInventoryRestoreNetworkRealWriterStates(t *testing.T) {
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		t.Skip("no boot ID")
	}
	helper, e := ownershipProcess(os.Getpid())
	if e != nil {
		t.Fatal(e)
	}
	inspect := func(t *testing.T, n *PersistentNetwork) error {
		t.Helper()
		if _, e := readPool(n.workspace); e != nil {
			t.Fatal("live reader refused", e)
		}
		owner := strings.Repeat("b", 32)
		s := &recoveryInventorySnapshot{files: map[string]*recoveryInventoryFile{}, dirs: map[string]RecoveryRootComponent{"persistent-network": {UID: 0, GID: 0, Mode: 0700}}}
		dir := filepath.Join(n.workspace, "persistent-network")
		entries, e := os.ReadDir(dir)
		if e != nil {
			t.Fatal(e)
		}
		for _, entry := range entries {
			raw, e := os.ReadFile(filepath.Join(dir, entry.Name()))
			if e != nil {
				t.Fatal(e)
			}
			s.files["persistent-network/"+entry.Name()] = &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{UID: 0, GID: 0, Mode: 0600, Size: int64(len(raw)), ContentSHA256: generationDigest(raw)}}
		}
		staged := s.files[restorePoolPath(n.claim.ID, "staged")]
		if staged == nil {
			t.Fatal("no staged record")
		}
		p := PersistentOwnership{OperationID: n.claim.ID, NetworkMode: "restricted_ipv4_egress", BootID: strings.TrimSpace(string(boot)), Helper: helper, PreparedAtUTC: time.Now().UTC(), NetworkClaimSHA256: staged.node.ContentSHA256}
		return s.inspectRetainedNetwork(RecoveryOwnerProfile{OwnerOperationID: owner}, map[string]PersistentOwnership{n.claim.ID: p}, map[string]RecoveryFleetRoute{n.claim.ID: {Owner: owner, NetworkMode: "restricted_ipv4_egress"}})
	}
	ctx := context.Background()
	t.Run("staged_then_released", func(t *testing.T) {
		n, _, _ := stagedFixture(t)
		restoreRefusal(t, inspect(t, n), RecoveryRefusalUnfinishedRestoreNetwork, restorePoolPath(n.claim.ID, "staged"))
		if e := n.Close(ctx); e != nil {
			t.Fatal(e)
		}
		restoreRefusal(t, inspect(t, n), RecoveryRefusalUnfinishedRestoreNetwork, restorePoolPath(n.claim.ID, "released"))
	})
	t.Run("failed_activation_then_released", func(t *testing.T) {
		n, k, stage := stagedFixture(t)
		n.net.executor = func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
			if strings.Join(args, " ") == "link set "+n.net.outer+" up" {
				return nil, errors.New("injected activation failure")
			}
			return k.run(ctx, input, binary, args...)
		}
		if _, e := n.ActivateForRestore(ctx, stage); e == nil {
			t.Fatal("injection missed")
		}
		n.net.executor = k.run
		restoreRefusal(t, inspect(t, n), RecoveryRefusalUnfinishedRestoreNetwork, restorePoolPath(n.claim.ID, "activation-intent"))
		if e := n.Close(ctx); e != nil {
			t.Fatal(e)
		}
		restoreRefusal(t, inspect(t, n), RecoveryRefusalUnfinishedRestoreNetwork, restorePoolPath(n.claim.ID, "released"))
	})
	t.Run("activated_then_released", func(t *testing.T) {
		n, _, stage := stagedFixture(t)
		if _, e := n.ActivateForRestore(ctx, stage); e != nil {
			t.Fatal(e)
		}
		restoreRefusal(t, inspect(t, n), RecoveryRefusalUnboundRestoreNetwork, restorePoolPath(n.claim.ID, "active"))
		if e := n.Close(ctx); e != nil {
			t.Fatal(e)
		}
		restoreRefusal(t, inspect(t, n), RecoveryRefusalUnboundRestoreNetwork, restorePoolPath(n.claim.ID, "active"))
	})
}

// A restore pool set in a real retained root, written by the pool's own file
// writer. The inventory refuses it with its typed reason and path, before
// and after release; an unfinished one refuses unfinished_restore_network.
// With the owner's checkpoint-network journal directory present but empty,
// the journal adapter (slice N2) names it first. Inspection changes no
// byte.
func TestRebootInventoryRestoreNetworkRealRoot(t *testing.T) {
	for _, tc := range []struct {
		name    string
		phases  []string
		journal bool
		reason  string
		path    string
	}{
		{"active", []string{"intent", "staged", "activation-intent", "active"}, false, RecoveryRefusalUnboundRestoreNetwork, "active"},
		{"released", []string{"intent", "staged", "activation-intent", "active", "released"}, false, RecoveryRefusalUnboundRestoreNetwork, "active"},
		{"staged", []string{"intent", "staged"}, false, RecoveryRefusalUnfinishedRestoreNetwork, "staged"},
		{"activation_intent", []string{"intent", "staged", "activation-intent"}, false, RecoveryRefusalUnfinishedRestoreNetwork, "activation-intent"},
		{"abandoned", []string{"intent", "staged", "released"}, false, RecoveryRefusalUnfinishedRestoreNetwork, "released"},
		{"active_without_activation", []string{"intent", "staged", "active"}, false, RecoveryRefusalRestoreNetworkRecord, "active"},
		// An empty journal directory: the request write never started
		// (CKP-06 N2). Before N2 the walk refused the family by name.
		{"journal", []string{"intent", "staged", "activation-intent", "active"}, true, RecoveryRefusalUnfinishedCheckpointNetwork, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			staged := restoreStageClaim(id, 1, p)
			staged.NamespaceDevice, staged.NamespaceInode = p.Namespace.Device, p.Namespace.Inode
			for _, phase := range tc.phases {
				v := staged
				if phase == "intent" {
					v = poolBase(staged)
				}
				if e := writePool(root, "."+phase+".json", v); e != nil {
					t.Fatal(e)
				}
			}
			raw, _ := json.Marshal(staged)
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
			if tc.journal {
				if e := os.Mkdir(filepath.Join(root, base, "checkpoint-network"), 0700); e != nil {
					t.Fatal(e)
				}
			}
			for _, name := range []string{"fleet", "fleet/" + id, "persistent-network"} {
				if e := os.Chown(filepath.Join(root, name), 0, 0); e != nil {
					t.Fatal(e)
				}
			}
			q.Root.Components[len(q.Root.Components)-1] = inventoryComponent(t, root)
			before := restoreTreeDigest(t, root)
			_, err := InspectRecoveryInventory(context.Background(), q)
			path := base + "checkpoint-network"
			if tc.path != "" {
				path = restorePoolPath(id, tc.path)
			}
			restoreRefusal(t, err, tc.reason, path)
			if restoreTreeDigest(t, root) != before {
				t.Fatal("inspection changed the root")
			}
			// The ordinary active-shaped set of the same claim is still
			// accepted: the restore rules change no ordinary form.
			if tc.name == "released" {
				for _, phase := range tc.phases {
					if e := os.Remove(filepath.Join(root, "persistent-network", id+"."+phase+".json")); e != nil {
						t.Fatal(e)
					}
				}
				ordinary := poolBase(staged)
				ordinary.HostPolicySHA256, ordinary.NamespacePolicySHA256, ordinary.HostIfIndex = staged.HostPolicySHA256, staged.NamespacePolicySHA256, staged.HostIfIndex
				for _, phase := range []string{"intent", "active"} {
					v := ordinary
					if phase == "intent" {
						v = poolBase(ordinary)
					}
					if e := writePool(root, "."+phase+".json", v); e != nil {
						t.Fatal(e)
					}
				}
				raw, _ := json.Marshal(ordinary)
				hash := sha256.Sum256(raw)
				p.NetworkClaimSHA256 = hex.EncodeToString(hash[:])
				inventoryJSON(t, root, base+"persistent-ownership/"+id+".prepared.json", p)
				launched.PreparedSHA256, _ = p.SHA256()
				inventoryJSON(t, root, base+"persistent-ownership/"+id+".launched.json", launched)
				if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
					t.Fatal("ordinary set refused", e)
				}
			}
		})
	}
}

// A missing-publication check hashes sparse guest disks along with their
// metadata. Stream the same bytes without allocating a disk-sized buffer.
func restoreFileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, readErr := io.Copy(h, f)
	if err := errors.Join(readErr, f.Close()); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func TestRestoreFileDigest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "disk")
	if _, err := restoreFileDigest(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	if got, err := restoreFileDigest(dir); err == nil || got != "" {
		t.Fatalf("read directory: %q, %v", got, err)
	}
	if err := os.WriteFile(path, []byte("header"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 1<<20+7); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restoreFileDigest(path); err != nil || got != generationDigest(data) {
		t.Fatalf("sparse file digest: %q, %v", got, err)
	}
}

// restoreTreeDigest hashes every name, mode and content below root.
func restoreTreeDigest(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	e := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		line := path + " " + info.Mode().String()
		if info.Mode().IsRegular() {
			digest, err := restoreFileDigest(path)
			if err != nil {
				return err
			}
			line += " " + digest
		}
		lines = append(lines, line)
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}
