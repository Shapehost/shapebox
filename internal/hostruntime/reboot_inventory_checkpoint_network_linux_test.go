//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestprotocol"
)

// checkpointNetworkCase is one owner's captured checkpoint-network journal
// and tenant pool (CKP-06 N2): a claimed restricted warm resume, its journal
// records by phase, the stage-shaped pool set by phase, the prepared
// runtimes and the routes.
type checkpointNetworkCase struct {
	owner, id string
	c         ResumeCommand
	proof     CheckpointNetworkEvidence
	staged    poolClaim
	resumes   map[string]ResumeCommand
	resumed   map[string]ResumeResult
	journal   map[string][]byte
	pool      map[string]map[string]poolClaim
	prepared  map[string]PersistentOwnership
	routes    map[string]RecoveryFleetRoute
	dirs      map[string]RecoveryRootComponent
	// files overrides or adds captured files by path after the defaults.
	files map[string]*recoveryInventoryFile
	// closed holds the bound receipts of resumes that did not complete
	// (CKP-106).
	closed map[string]inventoryResumeClosure
}

// newCheckpointNetworkCase is a completed restricted warm resume: the whole
// journal, the complete stage-shaped set, the resumed result carrying the
// journal's proof and the prepared runtime bound to the staged claim.
func newCheckpointNetworkCase(t *testing.T) *checkpointNetworkCase {
	t.Helper()
	c, proof := networkRestoreProofFixture()
	owner, id := strings.Repeat("b", 32), c.Identity.OperationID
	at := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	p := PersistentOwnership{OperationID: id, NetworkMode: "restricted_ipv4_egress", BootID: "old-boot", Helper: ProcessIdentity{2000000100, 1000}, PreparedAtUTC: at}
	staged := restoreStageClaim(id, proof.Request.TargetConfig.Slot, p)
	staged.TapMAC = proof.Stage.GatewayMAC
	raw, _ := json.Marshal(staged)
	digest := generationDigest(raw)
	p.NetworkClaimSHA256 = digest
	proof.Stage.ClaimSHA256 = digest
	proof.Request.ClaimSHA256 = digest
	proof.Acknowledgement.RequestSHA256 = proof.Request.SHA256()
	proof.Activation.Stage = proof.Stage
	if !checkpointNetworkProofValid(c, proof) {
		t.Fatal("invalid proof fixture")
	}
	k := &checkpointNetworkCase{owner: owner, id: id, c: c, proof: proof, staged: staged,
		resumes:  map[string]ResumeCommand{id: c},
		resumed:  map[string]ResumeResult{id: {Command: c, Status: PersistentStatus{Evidence: Evidence{CheckpointNetwork: &proof}}}},
		journal:  map[string][]byte{},
		pool:     map[string]map[string]poolClaim{id: {}},
		prepared: map[string]PersistentOwnership{id: p},
		routes:   map[string]RecoveryFleetRoute{id: {Owner: owner, NetworkMode: "restricted_ipv4_egress"}},
		dirs:     map[string]RecoveryRootComponent{"persistent-network": {UID: 0, GID: 0, Mode: 0700}, "fleet/" + owner + "/" + checkpointNetworkFamily: {UID: 0, GID: 0, Mode: 0700}},
		files:    map[string]*recoveryInventoryFile{},
	}
	k.setJournal("request", "ack", "active")
	k.setPool(id, "intent", "staged", "activation-intent", "active")
	return k
}

// setJournal replaces the journal with the writer's records of phases.
func (k *checkpointNetworkCase) setJournal(phases ...string) {
	k.journal = map[string][]byte{}
	for _, phase := range phases {
		var v any
		switch phase {
		case "request":
			v = checkpointNetworkIntent{1, k.c.ManifestSHA256, k.proof.Stage, k.proof.Request}
		case "ack":
			v = k.proof.Acknowledgement
		case "active":
			v = k.proof
		}
		raw, _ := json.Marshal(v)
		k.journal[phase] = raw
	}
}

// setPool replaces id's pool set with the restore writer's records of
// phases.
func (k *checkpointNetworkCase) setPool(id string, phases ...string) {
	k.pool[id] = map[string]poolClaim{}
	for _, phase := range phases {
		v := k.staged
		if phase == "intent" {
			v = poolBase(k.staged)
		}
		k.pool[id][phase] = v
	}
}

func (k *checkpointNetworkCase) path(phase string) string {
	return checkpointNetworkPath(k.owner, k.id, phase)
}

func (k *checkpointNetworkCase) snapshot() *recoveryInventorySnapshot {
	s := &recoveryInventorySnapshot{files: map[string]*recoveryInventoryFile{}, dirs: map[string]RecoveryRootComponent{}}
	for name, d := range k.dirs {
		s.dirs[name] = d
	}
	add := func(name string, raw []byte) {
		s.files[name] = &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{UID: 0, GID: 0, Mode: 0600, Size: int64(len(raw)), ContentSHA256: generationDigest(raw)}}
	}
	for phase, raw := range k.journal {
		add(k.path(phase), raw)
	}
	for id, phases := range k.pool {
		for phase, claim := range phases {
			raw, _ := json.Marshal(claim)
			add(restorePoolPath(id, phase), raw)
		}
	}
	for name, f := range k.files {
		s.files[name] = f
	}
	return s
}

func (k *checkpointNetworkCase) inspect() (*recoveryInventorySnapshot, error) {
	s := k.snapshot()
	owner := RecoveryOwnerProfile{OwnerOperationID: k.owner}
	journal, err := s.inspectCheckpointNetwork(owner, k.resumes, k.resumed, k.closed)
	if err != nil {
		return s, err
	}
	return s, s.inspectRetainedNetworkJournal(owner, k.prepared, k.routes, journal)
}

func checkpointNetworkRefusal(t *testing.T, err error, reason, path string) {
	t.Helper()
	var refusal *RecoveryInventoryRefusal
	if !errors.As(err, &refusal) || refusal.Reason != reason || refusal.Path != path {
		t.Fatalf("refusal %v, want %s at %s", err, reason, path)
	}
}

// The journal of a completed warm resume binds its stage-shaped set: every
// journal and pool record is consumed with its kind, and the edges name the
// writer order. The set after Close (released) is accepted the same way.
func TestRebootInventoryCheckpointNetworkAccepted(t *testing.T) {
	for _, released := range []bool{false, true} {
		k := newCheckpointNetworkCase(t)
		if released {
			k.setPool(k.id, "intent", "staged", "activation-intent", "active", "released")
		}
		// A completed resume of an unrestricted checkpoint has no
		// journal entry.
		isolated, _ := k.otherResume(strings.Repeat("0", 32))
		isolated.Manifest.Network = nil
		k.resumes[isolated.Identity.OperationID] = isolated
		k.resumed[isolated.Identity.OperationID] = ResumeResult{Command: isolated}
		s, err := k.inspect()
		if err != nil {
			t.Fatal(err)
		}
		kinds := map[string]string{k.path("request"): "intent", k.path("ack"): "result", k.path("active"): "result"}
		for phase := range k.pool[k.id] {
			kinds[restorePoolPath(k.id, phase)] = "network"
		}
		if len(s.files) != len(kinds) {
			t.Fatalf("%d files, want %d", len(s.files), len(kinds))
		}
		for name, f := range s.files {
			if !f.used || f.node.Kind != kinds[name] || f.node.OwnerOperationID != k.owner {
				t.Fatalf("%s: used %v kind %q owner %q", name, f.used, f.node.Kind, f.node.OwnerOperationID)
			}
		}
		edges := map[string]bool{}
		for _, e := range s.edges {
			if e.Kind != "command_parent" || edges[e.From+">"+e.To] {
				t.Fatalf("edge %+v", e)
			}
			edges[e.From+">"+e.To] = true
		}
		checkpoints := "fleet/" + k.owner + "/persistent-checkpoints/" + k.id
		want := []string{
			k.path("request") + ">" + checkpoints + ".resume-intent.json",
			k.path("ack") + ">" + k.path("request"),
			k.path("active") + ">" + k.path("ack"),
			checkpoints + ".resumed.json>" + k.path("active"),
			"fleet/" + k.owner + "/persistent-ownership/" + k.id + ".prepared.json>" + restorePoolPath(k.id, "staged"),
			k.path("request") + ">" + restorePoolPath(k.id, "staged"),
			k.path("active") + ">" + restorePoolPath(k.id, "active"),
		}
		for phase := range k.pool[k.id] {
			want = append(want, restorePoolPath(k.id, phase)+">fleet/"+k.id+".json")
			if phase != "intent" {
				want = append(want, restorePoolPath(k.id, phase)+">"+restorePoolPath(k.id, "intent"))
			}
		}
		if len(edges) != len(want) {
			t.Fatalf("%d edges, want %d: %v", len(edges), len(want), edges)
		}
		for _, e := range want {
			if !edges[e] {
				t.Fatalf("missing edge %s", e)
			}
		}
	}
}

// Every writer state of a resume that did not complete, and that no bound
// receipt closed, refuses unfinished_checkpoint_network at its latest
// journal record, whatever pool state the writer left beside it, including
// the abandoned (released) set of design §3.2's open N2 question. An unfinished journal entry is named
// before an N1 refusal of another set, and after every other pool rule.
func TestRebootInventoryCheckpointNetworkUnfinished(t *testing.T) {
	for _, tc := range []struct {
		journal []string
		pool    []string
	}{
		// The request follows the stage; the journal's ack follows the
		// guest; activation-intent and active follow the ack; the
		// journal's active follows the pool's; Close releases any of them.
		{[]string{"request"}, []string{"intent", "staged"}},
		{[]string{"request"}, []string{"intent", "staged", "released"}},
		{[]string{"request", "ack"}, []string{"intent", "staged"}},
		{[]string{"request", "ack"}, []string{"intent", "staged", "activation-intent"}},
		{[]string{"request", "ack"}, []string{"intent", "staged", "activation-intent", "released"}},
		{[]string{"request", "ack"}, []string{"intent", "staged", "activation-intent", "active"}},
		{[]string{"request", "ack"}, []string{"intent", "staged", "activation-intent", "active", "released"}},
		{[]string{"request", "ack", "active"}, []string{"intent", "staged", "activation-intent", "active"}},
		{[]string{"request", "ack", "active"}, []string{"intent", "staged", "activation-intent", "active", "released"}},
	} {
		t.Run(strings.Join(tc.journal, ",")+"/"+strings.Join(tc.pool, ","), func(t *testing.T) {
			k := newCheckpointNetworkCase(t)
			delete(k.resumed, k.id)
			k.setJournal(tc.journal...)
			k.setPool(k.id, tc.pool...)
			s, err := k.inspect()
			checkpointNetworkRefusal(t, err, RecoveryRefusalUnfinishedCheckpointNetwork, k.path(tc.journal[len(tc.journal)-1]))
			for name, f := range s.files {
				if f.used {
					t.Fatalf("%s bound", name)
				}
			}
		})
	}
	t.Run("empty_directory", func(t *testing.T) {
		k := newCheckpointNetworkCase(t)
		delete(k.resumed, k.id)
		k.setJournal()
		k.setPool(k.id, "intent", "staged")
		_, err := k.inspect()
		checkpointNetworkRefusal(t, err, RecoveryRefusalUnfinishedCheckpointNetwork, "fleet/"+k.owner+"/"+checkpointNetworkFamily)
	})
	for _, phase := range checkpointNetworkPhases {
		for _, raw := range []string{"", `{"version":1`} {
			t.Run("torn_"+phase+"_"+map[bool]string{true: "empty", false: "partial"}[raw == ""], func(t *testing.T) {
				k := newCheckpointNetworkCase(t)
				k.journal[phase] = []byte(raw)
				_, err := k.inspect()
				checkpointNetworkRefusal(t, err, RecoveryRefusalUnfinishedCheckpointNetwork, k.path(phase))
			})
		}
	}
	t.Run("before_unbound_set", func(t *testing.T) {
		for range 8 {
			k := newCheckpointNetworkCase(t)
			delete(k.resumed, k.id)
			k.setJournal("request")
			k.setPool(k.id, "intent", "staged")
			restoreNetworkSecond(k, "9", 3)
			_, err := k.inspect()
			checkpointNetworkRefusal(t, err, RecoveryRefusalUnfinishedCheckpointNetwork, k.path("request"))
		}
	})
	t.Run("smallest_path", func(t *testing.T) {
		for range 8 {
			// Two unfinished resumes: the smaller path is named, whichever
			// entry is read first.
			k := newCheckpointNetworkCase(t)
			delete(k.resumed, k.id)
			k.setJournal("request", "ack")
			k.setPool(k.id, "intent", "staged")
			second := strings.Repeat("0", 32)
			c, proof := k.otherResume(second)
			k.resumes[second] = c
			name := checkpointNetworkPath(k.owner, second, "request")
			raw, _ := json.Marshal(checkpointNetworkIntent{1, c.ManifestSHA256, proof.Stage, proof.Request})
			k.files[name] = &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{UID: 0, Mode: 0600, Size: int64(len(raw)), ContentSHA256: generationDigest(raw)}}
			_, err := k.inspect()
			checkpointNetworkRefusal(t, err, RecoveryRefusalUnfinishedCheckpointNetwork, name)
			// And with the smaller one last in order of IDs.
			k.files = map[string]*recoveryInventoryFile{}
			third := strings.Repeat("e", 32)
			c, proof = k.otherResume(third)
			k.resumes[third] = c
			name = checkpointNetworkPath(k.owner, third, "request")
			raw, _ = json.Marshal(checkpointNetworkIntent{1, c.ManifestSHA256, proof.Stage, proof.Request})
			k.files[name] = &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{UID: 0, Mode: 0600, Size: int64(len(raw)), ContentSHA256: generationDigest(raw)}}
			_, err = k.inspect()
			checkpointNetworkRefusal(t, err, RecoveryRefusalUnfinishedCheckpointNetwork, name)
		}
	})
	t.Run("other_resume_request", func(t *testing.T) {
		// A journal entry whose request names another resume.
		k := newCheckpointNetworkCase(t)
		second := strings.Repeat("0", 32)
		c, _ := k.otherResume(second)
		k.resumes[second] = c
		name := checkpointNetworkPath(k.owner, second, "request")
		k.files[name] = &recoveryInventoryFile{raw: k.journal["request"], node: RecoveryGraphNode{UID: 0, Mode: 0600, Size: int64(len(k.journal["request"])), ContentSHA256: generationDigest(k.journal["request"])}}
		_, err := k.inspect()
		checkpointNetworkRefusal(t, err, RecoveryRefusalCheckpointNetworkRecord, name)
	})
	t.Run("after_pool_rule", func(t *testing.T) {
		k := newCheckpointNetworkCase(t)
		delete(k.resumed, k.id)
		k.setJournal("request")
		k.setPool(k.id, "intent", "staged")
		delete(k.routes, k.id)
		if _, err := k.inspect(); err == nil || err.Error() != "retained inventory network route missing" {
			t.Fatalf("refusal %v", err)
		}
	})
}

// closeResume makes k's resume one that did not complete and was closed by
// a bound receipt (CKP-106): a launched resume's ordinary terminal recovery,
// or a never-launched retirement, which prepared no runtime.
func (k *checkpointNetworkCase) closeResume(launched bool) string {
	delete(k.resumed, k.id)
	receipt := "fleet/" + k.owner + "/persistent-checkpoints/" + k.id + ".resume-retired.json"
	if launched {
		receipt = "fleet/" + k.owner + "/persistent-checkpoints/" + k.id + ".ordinary-terminal.json"
	} else {
		delete(k.prepared, k.id)
	}
	k.closed = map[string]inventoryResumeClosure{k.id: {receipt: receipt, launched: launched}}
	return receipt
}

// A resume closed by a bound receipt (CKP-106) binds its partial journal
// and its released stage-shaped set to that receipt, in every state the
// receipt's executor leaves: a retirement (never launched) beside a
// request or no journal entry, an ordinary terminal recovery beside every
// journal prefix and the pool records the writer order allows. Every record
// is consumed with its kind and the edges name the writer order and the
// receipt.
func TestRebootInventoryCheckpointNetworkClosedResume(t *testing.T) {
	for _, tc := range []struct {
		launched bool
		journal  []string
		pool     []string
	}{
		{false, nil, nil},
		{false, nil, []string{"intent", "staged", "released"}},
		{false, []string{"request"}, []string{"intent", "staged", "released"}},
		{true, []string{"request"}, []string{"intent", "staged", "released"}},
		{true, []string{"request", "ack"}, []string{"intent", "staged", "released"}},
		{true, []string{"request", "ack"}, []string{"intent", "staged", "activation-intent", "released"}},
		{true, []string{"request", "ack"}, []string{"intent", "staged", "activation-intent", "active", "released"}},
		{true, []string{"request", "ack", "active"}, []string{"intent", "staged", "activation-intent", "active", "released"}},
	} {
		name := map[bool]string{true: "terminal", false: "retired"}[tc.launched] + "/" + strings.Join(tc.journal, ",") + "/" + strings.Join(tc.pool, ",")
		t.Run(name, func(t *testing.T) {
			k := newCheckpointNetworkCase(t)
			receipt := k.closeResume(tc.launched)
			k.setJournal(tc.journal...)
			if len(tc.journal) == 0 {
				delete(k.dirs, "fleet/"+k.owner+"/"+checkpointNetworkFamily)
			}
			if tc.pool == nil {
				delete(k.pool, k.id)
			} else {
				k.setPool(k.id, tc.pool...)
			}
			s, err := k.inspect()
			if err != nil {
				t.Fatal(err)
			}
			kinds := map[string]string{}
			for _, phase := range tc.journal {
				kinds[k.path(phase)] = map[bool]string{true: "intent", false: "result"}[phase == "request"]
			}
			for _, phase := range tc.pool {
				kinds[restorePoolPath(k.id, phase)] = "network"
			}
			if len(s.files) != len(kinds) {
				t.Fatalf("%d files, want %d", len(s.files), len(kinds))
			}
			for name, f := range s.files {
				if !f.used || f.node.Kind != kinds[name] || f.node.OwnerOperationID != k.owner {
					t.Fatalf("%s: used %v kind %q owner %q", name, f.used, f.node.Kind, f.node.OwnerOperationID)
				}
			}
			edges := map[string]bool{}
			for _, e := range s.edges {
				if e.Kind != "command_parent" || edges[e.From+">"+e.To] {
					t.Fatalf("edge %+v", e)
				}
				edges[e.From+">"+e.To] = true
			}
			var want []string
			if len(tc.journal) > 0 {
				want = append(want, k.path("request")+">fleet/"+k.owner+"/persistent-checkpoints/"+k.id+".resume-intent.json", receipt+">"+k.path(tc.journal[len(tc.journal)-1]))
				if len(tc.journal) > 1 {
					want = append(want, k.path("ack")+">"+k.path("request"))
				}
				if len(tc.journal) > 2 {
					want = append(want, k.path("active")+">"+k.path("ack"), k.path("active")+">"+restorePoolPath(k.id, "active"))
				}
				if tc.pool != nil {
					want = append(want, k.path("request")+">"+restorePoolPath(k.id, "staged"))
				}
			}
			if tc.pool != nil {
				want = append(want, receipt+">"+restorePoolPath(k.id, "released"))
				if tc.launched {
					want = append(want, "fleet/"+k.owner+"/persistent-ownership/"+k.id+".prepared.json>"+restorePoolPath(k.id, "staged"))
				}
				for _, phase := range tc.pool {
					want = append(want, restorePoolPath(k.id, phase)+">fleet/"+k.id+".json")
					if phase != "intent" {
						want = append(want, restorePoolPath(k.id, phase)+">"+restorePoolPath(k.id, "intent"))
					}
				}
			}
			if len(edges) != len(want) {
				t.Fatalf("%d edges, want %d: %v", len(edges), len(want), edges)
			}
			for _, e := range want {
				if !edges[e] {
					t.Fatalf("missing edge %s", e)
				}
			}
		})
	}
}

// Every state beside a closing receipt that its executor cannot leave
// refuses with its typed reason at the record that breaks the rule
// (CKP-106). A torn record and an empty journal directory stay unfinished.
func TestRebootInventoryCheckpointNetworkClosedResumeRules(t *testing.T) {
	full := []string{"intent", "staged", "activation-intent", "active", "released"}
	for _, tc := range []struct {
		name     string
		launched bool
		journal  []string
		pool     []string
		change   func(k *checkpointNetworkCase)
		reason   string
		path     string // journal phase, "pool:<phase>", "dir" or a failure text
	}{
		// Both executors prove the claim released first.
		{"retired_unreleased", false, []string{"request"}, []string{"intent", "staged"}, nil, RecoveryRefusalRestoreNetworkRecord, "pool:staged"},
		{"retired_unreleased_without_journal", false, nil, []string{"intent", "staged"}, nil, RecoveryRefusalRestoreNetworkRecord, "pool:staged"},
		{"terminal_unreleased", true, []string{"request", "ack", "active"}, full[:4], nil, RecoveryRefusalRestoreNetworkRecord, "pool:active"},
		// A retired resume never launched: no acknowledgement, no
		// activation, no prepared runtime.
		{"retired_ack", false, []string{"request", "ack"}, []string{"intent", "staged", "released"}, nil, RecoveryRefusalCheckpointNetworkRecord, "ack"},
		{"retired_activation", false, []string{"request"}, []string{"intent", "staged", "activation-intent", "released"}, nil, RecoveryRefusalRestoreNetworkRecord, "pool:activation-intent"},
		{"retired_activation_without_journal", false, nil, []string{"intent", "staged", "activation-intent", "released"}, nil, RecoveryRefusalRestoreNetworkRecord, "pool:activation-intent"},
		{"retired_prepared", false, []string{"request"}, []string{"intent", "staged", "released"}, nil, "", "retained inventory network prepared provenance"},
		// The writer order between the journal and the pool.
		{"terminal_activation_before_ack", true, []string{"request"}, []string{"intent", "staged", "activation-intent", "released"}, nil, RecoveryRefusalRestoreNetworkRecord, "pool:activation-intent"},
		{"terminal_proof_before_active", true, []string{"request", "ack", "active"}, []string{"intent", "staged", "activation-intent", "released"}, nil, RecoveryRefusalCheckpointNetworkRecord, "active"},
		// A launched resume always wrote its request, and its set binds
		// its prepared runtime.
		{"terminal_without_journal", true, nil, []string{"intent", "staged", "released"}, nil, RecoveryRefusalCheckpointNetworkRecord, "request"},
		// The closed resume's set is its owner's: a foreign route refuses.
		{"terminal_foreign_route", true, []string{"request"}, []string{"intent", "staged", "released"}, func(k *checkpointNetworkCase) {
			k.routes[k.id] = RecoveryFleetRoute{Owner: strings.Repeat("e", 32), NetworkMode: "restricted_ipv4_egress"}
		}, RecoveryRefusalRestoreNetworkRecord, "pool:released"},
		{"terminal_without_prepared", true, []string{"request"}, []string{"intent", "staged", "released"}, func(k *checkpointNetworkCase) { delete(k.prepared, k.id) }, "", "retained inventory network prepared provenance"},
		{"terminal_foreign_prepared", true, []string{"request"}, []string{"intent", "staged", "released"}, func(k *checkpointNetworkCase) {
			p := k.prepared[k.id]
			p.NetworkClaimSHA256 = strings.Repeat("e", 64)
			k.prepared[k.id] = p
		}, "", "retained inventory network prepared provenance"},
		// The prepared runtime is a restricted one, and the claim's owner
		// is that runtime's helper.
		{"terminal_unrestricted_prepared", true, []string{"request"}, []string{"intent", "staged", "released"}, func(k *checkpointNetworkCase) {
			p := k.prepared[k.id]
			p.NetworkMode = "isolated_no_nic"
			k.prepared[k.id] = p
		}, "", "retained inventory network prepared provenance"},
		{"terminal_other_helper", true, []string{"request"}, []string{"intent", "staged", "released"}, func(k *checkpointNetworkCase) {
			p := k.prepared[k.id]
			p.Helper.StartTicks++
			k.prepared[k.id] = p
		}, "", "retained inventory network prepared provenance"},
		{"terminal_late_claim", true, []string{"request"}, []string{"intent", "staged", "released"}, func(k *checkpointNetworkCase) {
			p := k.prepared[k.id]
			p.PreparedAtUTC = k.staged.CreatedAt.Add(-time.Second)
			k.prepared[k.id] = p
		}, "", "retained inventory network prepared provenance"},
		// The request names this set's stage.
		{"retired_other_stage", false, []string{"request"}, []string{"intent", "staged", "released"}, func(k *checkpointNetworkCase) {
			k.restage(k.staged.Slot%persistentNetworkSlots+1, k.proof.Stage.GatewayMAC)
			delete(k.resumed, k.id)
			k.setJournal("request")
		}, RecoveryRefusalCheckpointNetworkRecord, "request"},
		{"terminal_other_gateway", true, []string{"request", "ack"}, []string{"intent", "staged", "released"}, func(k *checkpointNetworkCase) {
			k.restage(k.staged.Slot, "06:00:00:00:00:01")
			delete(k.resumed, k.id)
			k.setJournal("request", "ack")
		}, RecoveryRefusalCheckpointNetworkRecord, "request"},
		{"retired_other_claim", false, []string{"request"}, []string{"intent", "staged", "released"}, func(k *checkpointNetworkCase) {
			k.staged.HostIfIndex++
			k.setPool(k.id, "intent", "staged", "released")
		}, RecoveryRefusalCheckpointNetworkRecord, "request"},
		// A request without its stage-shaped set.
		{"retired_request_without_set", false, []string{"request"}, nil, nil, RecoveryRefusalCheckpointNetworkRecord, "request"},
		{"terminal_request_ordinary_set", true, []string{"request"}, nil, func(k *checkpointNetworkCase) {
			claim := k.staged
			claim.InnerIfIndex, claim.TapIfIndex, claim.NamespaceDevice, claim.NamespaceInode, claim.TapMAC = 0, 0, 0, 0, ""
			raw, _ := json.Marshal(claim)
			p := k.prepared[k.id]
			p.NetworkClaimSHA256 = generationDigest(raw)
			k.prepared[k.id] = p
			k.pool[k.id] = map[string]poolClaim{"intent": poolBase(claim), "active": claim, "released": claim}
		}, RecoveryRefusalCheckpointNetworkRecord, "request"},
		// Torn records and the empty directory stay unfinished.
		{"retired_torn_request", false, []string{"request"}, []string{"intent", "staged", "released"}, func(k *checkpointNetworkCase) { k.journal["request"] = []byte{} }, RecoveryRefusalUnfinishedCheckpointNetwork, "request"},
		{"terminal_torn_ack", true, []string{"request", "ack"}, []string{"intent", "staged", "released"}, func(k *checkpointNetworkCase) { k.journal["ack"] = []byte(`{"version":1`) }, RecoveryRefusalUnfinishedCheckpointNetwork, "ack"},
		{"retired_empty_directory", false, nil, []string{"intent", "staged", "released"}, nil, RecoveryRefusalUnfinishedCheckpointNetwork, "dir"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 4 {
				k := newCheckpointNetworkCase(t)
				prepared := k.prepared[k.id]
				k.closeResume(tc.launched)
				if tc.name == "retired_prepared" {
					k.prepared[k.id] = prepared
				}
				k.setJournal(tc.journal...)
				if len(tc.journal) == 0 && tc.path != "dir" {
					delete(k.dirs, "fleet/"+k.owner+"/"+checkpointNetworkFamily)
				}
				if tc.pool == nil {
					delete(k.pool, k.id)
				} else {
					k.setPool(k.id, tc.pool...)
				}
				if tc.change != nil {
					tc.change(k)
				}
				_, err := k.inspect()
				switch {
				case tc.reason == "":
					if err == nil || err.Error() != tc.path {
						t.Fatalf("refusal %v, want %s", err, tc.path)
					}
				case tc.path == "dir":
					checkpointNetworkRefusal(t, err, tc.reason, "fleet/"+k.owner+"/"+checkpointNetworkFamily)
				case strings.HasPrefix(tc.path, "pool:"):
					checkpointNetworkRefusal(t, err, tc.reason, restorePoolPath(k.id, strings.TrimPrefix(tc.path, "pool:")))
				default:
					checkpointNetworkRefusal(t, err, tc.reason, k.path(tc.path))
				}
			}
		})
	}
	t.Run("unclosed_beside_closed", func(t *testing.T) {
		// A closed resume binds only itself: another resume's unfinished
		// entry still refuses.
		for range 8 {
			k := newCheckpointNetworkCase(t)
			k.closeResume(false)
			k.setJournal("request")
			k.setPool(k.id, "intent", "staged", "released")
			second := strings.Repeat("0", 32)
			c, proof := k.otherResume(second)
			k.resumes[second] = c
			name := checkpointNetworkPath(k.owner, second, "request")
			raw, _ := json.Marshal(checkpointNetworkIntent{1, c.ManifestSHA256, proof.Stage, proof.Request})
			k.files[name] = &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{UID: 0, Mode: 0600, Size: int64(len(raw)), ContentSHA256: generationDigest(raw)}}
			_, err := k.inspect()
			checkpointNetworkRefusal(t, err, RecoveryRefusalUnfinishedCheckpointNetwork, name)
		}
	})
	t.Run("closed_unrestricted_resume", func(t *testing.T) {
		// A closed resume of an unrestricted checkpoint has no journal
		// and no set; one with a request refuses as any such request.
		k := newCheckpointNetworkCase(t)
		k.closeResume(true)
		c := k.c
		c.Manifest.Network = nil
		k.resumes[k.id] = c
		k.setJournal()
		delete(k.dirs, "fleet/"+k.owner+"/"+checkpointNetworkFamily)
		delete(k.pool, k.id)
		p := k.prepared[k.id]
		p.NetworkMode = "isolated_no_nic"
		k.prepared[k.id] = p
		if _, err := k.inspect(); err != nil {
			t.Fatal(err)
		}
		k.dirs["fleet/"+k.owner+"/"+checkpointNetworkFamily] = RecoveryRootComponent{UID: 0, GID: 0, Mode: 0700}
		k.setJournal("request")
		_, err := k.inspect()
		checkpointNetworkRefusal(t, err, RecoveryRefusalCheckpointNetworkRecord, k.path("request"))
	})
}

// The closure map names each bound receipt with its launch: a retirement
// never launched, an ordinary terminal recovery did (CKP-106).
func TestRebootInventoryResumeClosures(t *testing.T) {
	owner := RecoveryOwnerProfile{OwnerOperationID: strings.Repeat("b", 32)}
	retired, terminal := strings.Repeat("1", 32), strings.Repeat("2", 32)
	got := inventoryResumeClosures(owner, map[string]CheckpointResumeRetirementResult{retired: {}}, map[string]OrdinaryResumeRecoveryResult{terminal: {}})
	base := "fleet/" + owner.OwnerOperationID + "/persistent-checkpoints/"
	want := map[string]inventoryResumeClosure{
		retired:  {receipt: base + retired + ".resume-retired.json"},
		terminal: {receipt: base + terminal + ".ordinary-terminal.json", launched: true},
	}
	if len(got) != len(want) || got[retired] != want[retired] || got[terminal] != want[terminal] {
		t.Fatalf("closures %+v, want %+v", got, want)
	}
	if len(inventoryResumeClosures(owner, nil, nil)) != 0 {
		t.Fatal("closures without receipts")
	}
}

// A completed resume's journal binds through its result even beside a
// closure (which the adapters never accept together, CKP-106): the proof
// is the result's, not a receipt's.
func TestRebootInventoryCheckpointNetworkCompletedBesideClosure(t *testing.T) {
	k := newCheckpointNetworkCase(t)
	k.setPool(k.id, "intent", "staged", "activation-intent", "active", "released")
	receipt := "fleet/" + k.owner + "/persistent-checkpoints/" + k.id + ".ordinary-terminal.json"
	k.closed = map[string]inventoryResumeClosure{k.id: {receipt: receipt, launched: true}}
	s, err := k.inspect()
	if err != nil {
		t.Fatal(err)
	}
	resumed := false
	for _, e := range s.edges {
		if e.From == receipt {
			t.Fatalf("receipt edge %+v beside a completed resume", e)
		}
		resumed = resumed || (e.From == "fleet/"+k.owner+"/persistent-checkpoints/"+k.id+".resumed.json" && e.To == k.path("active"))
	}
	if !resumed {
		t.Fatal("completed resume not bound to its result")
	}
}

// otherResume is k's resume command and proof for another resume
// operation id of the same checkpoint and stage.
func (k *checkpointNetworkCase) otherResume(id string) (ResumeCommand, CheckpointNetworkEvidence) {
	c := k.c
	c.Identity.OperationID = id
	p := k.proof
	p.Stage.OperationID = id
	p.Request.ResumeOperationID, p.Request.RuntimeID, p.Request.ResumeCommandSHA256 = id, id, c.SHA256()
	p.Acknowledgement.RequestSHA256 = p.Request.SHA256()
	p.Activation.Stage = p.Stage
	return c, p
}

// restage rewrites k's proof, journal and resumed evidence for a stage of
// the same claim digest with slot's addresses and gateway MAC: a
// self-consistent journal that restoreStage could not have produced for
// k's staged claim.
func (k *checkpointNetworkCase) restage(slot int, gateway string) {
	a := persistentPoolAddresses(slot)
	p := k.proof
	p.Stage.Config, p.Stage.GatewayMAC = a.PersistentNetworkConfig, gateway
	p.Request.TargetConfig = guestprotocol.NetworkConfig{Slot: slot, GuestCIDR: a.GuestCIDR, Gateway: a.Gateway, MAC: a.MAC, GatewayMAC: gateway}
	p.Acknowledgement.RequestSHA256 = p.Request.SHA256()
	p.Acknowledgement.Observed.Config = p.Request.TargetConfig
	p.Activation.Stage = p.Stage
	if !checkpointNetworkProofValid(k.c, p) {
		panic("restaged proof invalid")
	}
	k.proof = p
	k.setJournal("request", "ack", "active")
	k.resumed[k.id] = ResumeResult{Command: k.c, Status: PersistentStatus{Evidence: Evidence{CheckpointNetwork: &p}}}
}

// restoreNetworkSecond adds a complete stage-shaped set of another resume
// of k's owner that no journal binds (N1's unbound form), on slot.
func restoreNetworkSecond(k *checkpointNetworkCase, digit string, slot int) string {
	id := strings.Repeat(digit, 32)
	p := k.prepared[k.id]
	p.OperationID = id
	staged := restoreStageClaim(id, slot, p)
	raw, _ := json.Marshal(staged)
	p.NetworkClaimSHA256 = generationDigest(raw)
	k.prepared[id] = p
	k.routes[id] = RecoveryFleetRoute{Owner: k.owner, NetworkMode: "restricted_ipv4_egress"}
	k.pool[id] = map[string]poolClaim{"intent": poolBase(staged), "staged": staged, "activation-intent": staged, "active": staged}
	return id
}

// A completed journal beside an unbound set of another resume: the bound
// set is accepted and the other keeps N1's unbound refusal.
func TestRebootInventoryCheckpointNetworkBindsOnlyItsSet(t *testing.T) {
	for range 8 {
		k := newCheckpointNetworkCase(t)
		other := restoreNetworkSecond(k, "9", 3)
		s, err := k.inspect()
		restoreRefusal(t, err, RecoveryRefusalUnboundRestoreNetwork, restorePoolPath(other, "active"))
		if !s.files[restorePoolPath(k.id, "staged")].used || s.files[restorePoolPath(other, "staged")].used {
			t.Fatal("binding crossed sets")
		}
	}
}

// Every journal or pool state the writers cannot leave for a claimed
// restricted warm resume refuses checkpoint_network_record at the record
// that breaks the rule.
func TestRebootInventoryCheckpointNetworkRecordRules(t *testing.T) {
	file := func(raw []byte, mode, uid uint32) *recoveryInventoryFile {
		return &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{UID: uid, Mode: mode, Size: int64(len(raw)), ContentSHA256: generationDigest(raw)}}
	}
	cases := []struct {
		name  string
		setup func(*checkpointNetworkCase)
		path  func(*checkpointNetworkCase) string
	}{
		{"directory_mode", func(k *checkpointNetworkCase) {
			k.dirs["fleet/"+k.owner+"/"+checkpointNetworkFamily] = RecoveryRootComponent{UID: 0, Mode: 0750}
		}, func(k *checkpointNetworkCase) string { return "fleet/" + k.owner + "/" + checkpointNetworkFamily }},
		{"directory_owner", func(k *checkpointNetworkCase) {
			k.dirs["fleet/"+k.owner+"/"+checkpointNetworkFamily] = RecoveryRootComponent{UID: 65536, Mode: 0700}
		}, func(k *checkpointNetworkCase) string { return "fleet/" + k.owner + "/" + checkpointNetworkFamily }},
		{"subdirectory", func(k *checkpointNetworkCase) {
			k.dirs["fleet/"+k.owner+"/"+checkpointNetworkFamily+"/"+k.id] = RecoveryRootComponent{UID: 0, Mode: 0700}
		}, func(k *checkpointNetworkCase) string {
			return "fleet/" + k.owner + "/" + checkpointNetworkFamily + "/" + k.id
		}},
		{"record_mode", func(k *checkpointNetworkCase) {
			k.files[k.path("ack")] = file(k.journal["ack"], 0644, 0)
		}, func(k *checkpointNetworkCase) string { return k.path("ack") }},
		{"record_owner", func(k *checkpointNetworkCase) {
			k.files[k.path("request")] = file(k.journal["request"], 0600, 65536)
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
		{"record_size", func(k *checkpointNetworkCase) {
			f := file(k.journal["active"], 0600, 0)
			f.node.Size = checkpointNetworkRecordMaxBytes + 1
			k.files[k.path("active")] = f
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"record_unread", func(k *checkpointNetworkCase) {
			f := file(k.journal["request"], 0600, 0)
			f.raw = nil
			k.files[k.path("request")] = f
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
		{"noncanonical", func(k *checkpointNetworkCase) {
			k.journal["ack"] = append([]byte(" "), k.journal["ack"]...)
		}, func(k *checkpointNetworkCase) string { return k.path("ack") }},
		{"unknown_field", func(k *checkpointNetworkCase) {
			// The writer's bytes with one more member.
			raw := k.journal["request"]
			k.journal["request"] = append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"extra":1}`)...)
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
		{"unknown_phase", func(k *checkpointNetworkCase) {
			k.files[checkpointNetworkPath(k.owner, k.id, "rebind")] = file(k.journal["ack"], 0600, 0)
		}, func(k *checkpointNetworkCase) string { return checkpointNetworkPath(k.owner, k.id, "rebind") }},
		{"unknown_suffix", func(k *checkpointNetworkCase) {
			name := "fleet/" + k.owner + "/" + checkpointNetworkFamily + "/" + k.id + ".ack.tmp"
			k.files[name] = file(k.journal["ack"], 0600, 0)
		}, func(k *checkpointNetworkCase) string {
			return "fleet/" + k.owner + "/" + checkpointNetworkFamily + "/" + k.id + ".ack.tmp"
		}},
		{"unknown_id", func(k *checkpointNetworkCase) {
			k.files[checkpointNetworkPath(k.owner, "NOT-AN-ID", "ack")] = file(k.journal["ack"], 0600, 0)
		}, func(k *checkpointNetworkCase) string { return checkpointNetworkPath(k.owner, "NOT-AN-ID", "ack") }},
		{"extra_suffix", func(k *checkpointNetworkCase) {
			name := k.path("ack") + ".tmp"
			k.files[name] = file(k.journal["ack"], 0600, 0)
		}, func(k *checkpointNetworkCase) string { return k.path("ack") + ".tmp" }},
		{"short_name", func(k *checkpointNetworkCase) {
			name := "fleet/" + k.owner + "/" + checkpointNetworkFamily + "/" + k.id + ".json"
			k.files[name] = file(k.journal["ack"], 0600, 0)
		}, func(k *checkpointNetworkCase) string {
			return "fleet/" + k.owner + "/" + checkpointNetworkFamily + "/" + k.id + ".json"
		}},
		{"no_resume", func(k *checkpointNetworkCase) {
			delete(k.resumes, k.id)
			delete(k.resumed, k.id)
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
		{"isolated_resume", func(k *checkpointNetworkCase) {
			c := k.c
			c.Manifest.Network = nil
			k.resumes[k.id] = c
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
		{"ack_without_request", func(k *checkpointNetworkCase) {
			delete(k.resumed, k.id)
			k.setJournal("ack")
		}, func(k *checkpointNetworkCase) string { return k.path("ack") }},
		{"active_without_request", func(k *checkpointNetworkCase) {
			delete(k.resumed, k.id)
			k.setJournal("active")
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"active_without_ack", func(k *checkpointNetworkCase) {
			delete(k.resumed, k.id)
			k.setJournal("request", "active")
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"request_version", func(k *checkpointNetworkCase) {
			k.journal["request"], _ = json.Marshal(checkpointNetworkIntent{2, k.c.ManifestSHA256, k.proof.Stage, k.proof.Request})
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
		{"request_manifest", func(k *checkpointNetworkCase) {
			k.journal["request"], _ = json.Marshal(checkpointNetworkIntent{1, strings.Repeat("e", 64), k.proof.Stage, k.proof.Request})
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
		{"request_generation", func(k *checkpointNetworkCase) {
			q := k.proof.Request
			q.Generation++
			raw, _ := json.Marshal(checkpointNetworkIntent{1, k.c.ManifestSHA256, k.proof.Stage, q})
			k.journal["request"] = raw
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
		{"ack_ifindex", func(k *checkpointNetworkCase) {
			// Valid for the request, but not the manifest's NIC.
			ack := k.proof.Acknowledgement
			ack.Observed.IfIndex = 3
			k.journal["ack"], _ = json.Marshal(ack)
		}, func(k *checkpointNetworkCase) string { return k.path("ack") }},
		{"ack_request", func(k *checkpointNetworkCase) {
			ack := k.proof.Acknowledgement
			ack.Generation++
			k.journal["ack"], _ = json.Marshal(ack)
		}, func(k *checkpointNetworkCase) string { return k.path("ack") }},
		{"active_invalid", func(k *checkpointNetworkCase) {
			p := k.proof
			p.Activation.Version = 2
			k.journal["active"], _ = json.Marshal(p)
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"active_invalid_unfinished", func(k *checkpointNetworkCase) {
			// Not a writer state even before the result exists.
			delete(k.resumed, k.id)
			p := k.proof
			p.Activation.Version = 2
			k.journal["active"], _ = json.Marshal(p)
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"active_stage", func(k *checkpointNetworkCase) {
			// A proof for another staged claim than the request names.
			p := k.proof
			p.Stage.ClaimSHA256 = strings.Repeat("8", 64)
			p.Request.ClaimSHA256 = p.Stage.ClaimSHA256
			p.Acknowledgement.RequestSHA256 = p.Request.SHA256()
			p.Activation.Stage = p.Stage
			k.journal["active"], _ = json.Marshal(p)
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"active_stage_unfinished", func(k *checkpointNetworkCase) {
			// The same proof for another staged claim, before the result
			// exists: not a writer state either.
			delete(k.resumed, k.id)
			p := k.proof
			p.Stage.ClaimSHA256 = strings.Repeat("8", 64)
			p.Request.ClaimSHA256 = p.Stage.ClaimSHA256
			p.Acknowledgement.RequestSHA256 = p.Request.SHA256()
			p.Activation.Stage = p.Stage
			k.journal["active"], _ = json.Marshal(p)
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"completed_request_only", func(k *checkpointNetworkCase) {
			k.setJournal("request")
		}, func(k *checkpointNetworkCase) string { return k.path("ack") }},
		{"completed_without_active", func(k *checkpointNetworkCase) {
			k.setJournal("request", "ack")
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"completed_without_evidence", func(k *checkpointNetworkCase) {
			k.resumed[k.id] = ResumeResult{Command: k.c}
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"completed_other_evidence", func(k *checkpointNetworkCase) {
			p := k.proof
			p.Activation.Stage.Config.DNSServer = "8.8.8.8"
			k.resumed[k.id] = ResumeResult{Command: k.c, Status: PersistentStatus{Evidence: Evidence{CheckpointNetwork: &p}}}
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"completed_without_journal", func(k *checkpointNetworkCase) {
			k.setJournal()
			delete(k.dirs, "fleet/"+k.owner+"/"+checkpointNetworkFamily)
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
		{"set_absent", func(k *checkpointNetworkCase) {
			delete(k.pool, k.id)
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"set_ordinary", func(k *checkpointNetworkCase) {
			// An active-shaped set of the same ID, bound to the prepared
			// runtime: the ID would match two forms.
			claim := poolBase(k.staged)
			claim.HostPolicySHA256, claim.NamespacePolicySHA256, claim.HostIfIndex = k.staged.HostPolicySHA256, k.staged.NamespacePolicySHA256, k.staged.HostIfIndex
			k.pool[k.id] = map[string]poolClaim{"intent": poolBase(claim), "active": claim}
			raw, _ := json.Marshal(claim)
			p := k.prepared[k.id]
			p.NetworkClaimSHA256 = generationDigest(raw)
			k.prepared[k.id] = p
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"set_incomplete", func(k *checkpointNetworkCase) {
			k.setPool(k.id, "intent", "staged", "activation-intent")
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"set_abandoned", func(k *checkpointNetworkCase) {
			k.setPool(k.id, "intent", "staged", "released")
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"set_other_owner", func(k *checkpointNetworkCase) {
			k.routes[k.id] = RecoveryFleetRoute{Owner: strings.Repeat("e", 32), NetworkMode: "restricted_ipv4_egress"}
		}, func(k *checkpointNetworkCase) string { return k.path("active") }},
		{"stage_other_slot", func(k *checkpointNetworkCase) {
			// The journal and the result consistently name the staged
			// claim's digest but another slot's addresses.
			k.restage(3, k.proof.Stage.GatewayMAC)
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
		{"stage_other_gateway", func(k *checkpointNetworkCase) {
			k.restage(k.proof.Request.TargetConfig.Slot, "06:11:22:33:44:77")
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
		{"set_other_claim", func(k *checkpointNetworkCase) {
			// The set stages another claim than the journal names; the
			// prepared runtime follows the set.
			k.staged.HostIfIndex++
			k.setPool(k.id, "intent", "staged", "activation-intent", "active")
			raw, _ := json.Marshal(k.staged)
			p := k.prepared[k.id]
			p.NetworkClaimSHA256 = generationDigest(raw)
			k.prepared[k.id] = p
		}, func(k *checkpointNetworkCase) string { return k.path("request") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := newCheckpointNetworkCase(t)
			tc.setup(k)
			_, err := k.inspect()
			checkpointNetworkRefusal(t, err, RecoveryRefusalCheckpointNetworkRecord, tc.path(k))
		})
	}
}

// The prepared runtime binds the journal's set by the staged claim digest,
// its owner digest and its creation time (N1's rule, applied to the bound
// set).
func TestRebootInventoryCheckpointNetworkPreparedBinding(t *testing.T) {
	for _, mode := range []string{"no_prepared", "no_nic", "other_digest", "other_helper", "late_claim"} {
		t.Run(mode, func(t *testing.T) {
			k := newCheckpointNetworkCase(t)
			p := k.prepared[k.id]
			switch mode {
			case "no_prepared":
				delete(k.prepared, k.id)
			case "no_nic":
				p.NetworkMode = "isolated_no_nic"
			case "other_digest":
				p.NetworkClaimSHA256 = strings.Repeat("e", 64)
			case "other_helper":
				p.Helper.StartTicks++
			case "late_claim":
				p.PreparedAtUTC = k.staged.CreatedAt.Add(-time.Second)
			}
			if mode != "no_prepared" {
				k.prepared[k.id] = p
			}
			if _, err := k.inspect(); err == nil || err.Error() != "retained inventory network prepared provenance" {
				t.Fatalf("refusal %v", err)
			}
		})
	}
}

func fileOwner(info os.FileInfo) (uint32, uint32) {
	st := info.Sys().(*syscall.Stat_t)
	return st.Uid, st.Gid
}

// checkpointNetworkCapture captures every file below the given root-relative
// directories of root into an inventory snapshot, with each file's real
// owner, mode and size.
func checkpointNetworkCapture(t *testing.T, root string, dirs ...string) *recoveryInventorySnapshot {
	t.Helper()
	s := &recoveryInventorySnapshot{files: map[string]*recoveryInventoryFile{}, dirs: map[string]RecoveryRootComponent{}}
	for _, dir := range dirs {
		st, e := os.Lstat(filepath.Join(root, dir))
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		uid, gid := fileOwner(st)
		s.dirs[dir] = RecoveryRootComponent{UID: uid, GID: gid, Mode: uint32(st.Mode().Perm())}
		entries, e := os.ReadDir(filepath.Join(root, dir))
		if e != nil {
			t.Fatal(e)
		}
		for _, entry := range entries {
			name := filepath.Join(root, dir, entry.Name())
			info, e := os.Lstat(name)
			if e != nil {
				t.Fatal(e)
			}
			raw, e := os.ReadFile(name)
			if e != nil {
				t.Fatal(e)
			}
			uid, gid := fileOwner(info)
			s.files[dir+"/"+entry.Name()] = &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{UID: uid, GID: gid, Mode: uint32(info.Mode().Perm()), Size: info.Size(), ContentSHA256: generationDigest(raw)}}
		}
	}
	return s
}

// The real writers' states, captured after each step of a restricted warm
// resume: the pool's SetupForRestore, ActivateForRestore and Close over the
// fake kernel the pool tests use, and the journal's checkpointDirectory and
// writeExclusive request (as prepareCheckpointNetwork writes it) and
// checkpointRebindAndActivate with the real acknowledgement and proof
// writers. Until the resumed result exists every state refuses
// unfinished_checkpoint_network at its latest record; with it, the finished
// journal binds the set.
func TestRebootInventoryCheckpointNetworkRealWriterStates(t *testing.T) {
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		t.Skip("no boot ID")
	}
	helper, e := ownershipProcess(os.Getpid())
	if e != nil {
		t.Fatal(e)
	}
	requireForwarding(t)
	requirePoolTransactionLock(t)
	ctx := context.Background()
	owner := strings.Repeat("b", 32)
	for _, failure := range []string{"none", "abandon", "activate", "publish", "close"} {
		t.Run(failure, func(t *testing.T) {
			c, sourceProof := networkRestoreProofFixture()
			id := c.Identity.OperationID
			k := newPoolKernel()
			workspace := privatePoolWorkspace(t)
			n := poolFixture(t, k, workspace, id)
			n.namespaceIdentity = func() (ObjectIdentity, error) { return ObjectIdentity{Device: 1, Inode: 42}, nil }
			stage, e := n.SetupForRestorePreferringFreshSlot(ctx, 61002, c.Manifest.Network.Config.Slot)
			if e != nil {
				t.Fatal(e)
			}
			// prepareCheckpointNetwork's request, from the real stage.
			a := persistentPoolAddresses(n.claim.Slot)
			target := guestprotocol.NetworkConfig{Slot: n.claim.Slot, GuestCIDR: a.GuestCIDR, Gateway: a.Gateway, MAC: a.MAC, GatewayMAC: stage.GatewayMAC}
			q := sourceProof.Request
			q.ClaimSHA256, q.TargetConfig = stage.ClaimSHA256, target
			owners := filepath.Join(workspace, "fleet", owner)
			if e := os.MkdirAll(owners, 0700); e != nil {
				t.Fatal(e)
			}
			dir, e := checkpointDirectory(owners, checkpointNetworkFamily)
			if e != nil {
				t.Fatal(e)
			}
			if e := writeExclusive(dir, id+".request.json", checkpointNetworkIntent{1, c.ManifestSHA256, stage, q}); e != nil {
				t.Fatal(e)
			}
			raw, e := os.ReadFile(filepath.Join(workspace, "persistent-network", id+".staged.json"))
			if e != nil {
				t.Fatal(e)
			}
			p := PersistentOwnership{OperationID: id, NetworkMode: "restricted_ipv4_egress", BootID: strings.TrimSpace(string(boot)), Helper: helper, PreparedAtUTC: time.Now().UTC(), NetworkClaimSHA256: generationDigest(raw)}
			// inspect reads the captured journal and pool. closed holds the
			// receipt that closed the resume (CKP-106); a retired resume
			// never prepared a runtime.
			inspect := func(t *testing.T, resumed map[string]ResumeResult, closed map[string]inventoryResumeClosure) (*recoveryInventorySnapshot, error) {
				t.Helper()
				if _, e := readPool(workspace); e != nil {
					t.Fatal("live pool reader refused", e)
				}
				s := checkpointNetworkCapture(t, workspace, "persistent-network", "fleet/"+owner+"/"+checkpointNetworkFamily)
				o := RecoveryOwnerProfile{OwnerOperationID: owner}
				journal, err := s.inspectCheckpointNetwork(o, map[string]ResumeCommand{id: c}, resumed, closed)
				if err != nil {
					return s, err
				}
				prepared := map[string]PersistentOwnership{id: p}
				if j, ok := closed[id]; ok && !j.launched {
					prepared = nil
				}
				return s, s.inspectRetainedNetworkJournal(o, prepared, map[string]RecoveryFleetRoute{id: {Owner: owner, NetworkMode: "restricted_ipv4_egress"}}, journal)
			}
			retired := map[string]inventoryResumeClosure{id: {receipt: "fleet/" + owner + "/persistent-checkpoints/" + id + ".resume-retired.json"}}
			terminal := map[string]inventoryResumeClosure{id: {receipt: "fleet/" + owner + "/persistent-checkpoints/" + id + ".ordinary-terminal.json", launched: true}}
			// closedBound requires the closed resume's journal and released
			// set to be accepted, every captured record bound.
			closedBound := func(t *testing.T, closed map[string]inventoryResumeClosure, want int) {
				t.Helper()
				s, err := inspect(t, nil, closed)
				if err != nil {
					t.Fatal("closed journal refused", err)
				}
				for name, f := range s.files {
					if !f.used {
						t.Fatalf("%s not bound", name)
					}
				}
				if len(s.files) != want {
					t.Fatalf("%d records, want %d", len(s.files), want)
				}
			}
			path := func(phase string) string { return checkpointNetworkPath(owner, id, phase) }
			_, err := inspect(t, nil, nil)
			checkpointNetworkRefusal(t, err, RecoveryRefusalUnfinishedCheckpointNetwork, path("request"))
			if failure == "abandon" {
				// CKP-106: the resume stopped after its request. Its
				// closing receipt binds the journal only once Close
				// released the staged claim, as both executors prove.
				_, err = inspect(t, nil, retired)
				checkpointNetworkRefusal(t, err, RecoveryRefusalRestoreNetworkRecord, restorePoolPath(id, "staged"))
				if e := n.Close(ctx); e != nil {
					t.Fatal(e)
				}
				closedBound(t, retired, 4)
				closedBound(t, terminal, 4)
				return
			}
			ack := guestprotocol.NetworkRebindResult{Version: 1, RequestSHA256: q.SHA256(), GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, Generation: q.Generation, Observed: guestprotocol.NetworkObservation{IfIndex: c.Manifest.Network.IfIndex, Config: target, Up: true, IPv6Disabled: true, DNS: "1.1.1.1"}}
			proof, e := checkpointRebindAndActivate(ctx, CheckpointNetworkEvidence{Version: 1, Stage: stage, Request: q}, c.Manifest.Network.IfIndex,
				func(ctx context.Context) error { return n.VerifyClosedForRestore(ctx, stage) },
				func(_ context.Context, r guestprotocol.Request) (guestprotocol.Response, error) {
					return guestprotocol.Response{Version: 1, ID: r.ID, Network: &ack}, nil
				},
				func(r guestprotocol.NetworkRebindResult) error { return writeExclusive(dir, id+".ack.json", r) },
				func(ctx context.Context, s PersistentNetworkStage) (PersistentNetworkActivation, error) {
					if failure == "activate" {
						return PersistentNetworkActivation{}, errors.New("injected activation failure")
					}
					return n.ActivateForRestore(ctx, s)
				},
				func(v CheckpointNetworkEvidence) error {
					if failure == "publish" {
						return errors.New("injected proof write failure")
					}
					return writeExclusive(dir, id+".active.json", v)
				})
			switch failure {
			case "activate", "publish":
				if e == nil {
					t.Fatal("injection missed")
				}
				// The guest acknowledged; the activation never finished or
				// its proof was never written.
				_, err = inspect(t, nil, nil)
				checkpointNetworkRefusal(t, err, RecoveryRefusalUnfinishedCheckpointNetwork, path("ack"))
				// Unreleased, the set is not what a receipt's executor
				// leaves: an injected activation never wrote its pool
				// records, an injected proof write followed them.
				latest := "staged"
				if failure == "publish" {
					latest = "active"
				}
				_, err = inspect(t, nil, terminal)
				checkpointNetworkRefusal(t, err, RecoveryRefusalRestoreNetworkRecord, restorePoolPath(id, latest))
				if e := n.Close(ctx); e != nil {
					t.Fatal(e)
				}
				// The abandoned set beside its partial journal stays
				// unfinished without a receipt (CKP-106).
				_, err = inspect(t, nil, nil)
				checkpointNetworkRefusal(t, err, RecoveryRefusalUnfinishedCheckpointNetwork, path("ack"))
				// A terminal receipt binds it; a retirement cannot, since
				// a guest acknowledged.
				want := 5
				if failure == "publish" {
					want = 7
				}
				closedBound(t, terminal, want)
				_, err = inspect(t, nil, retired)
				checkpointNetworkRefusal(t, err, RecoveryRefusalCheckpointNetworkRecord, path("ack"))
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			_, err = inspect(t, nil, nil)
			checkpointNetworkRefusal(t, err, RecoveryRefusalUnfinishedCheckpointNetwork, path("active"))
			if failure == "close" {
				if e := n.Close(ctx); e != nil {
					t.Fatal(e)
				}
				// CKP-106: the whole journal and the released set of a
				// resume that never wrote its result, closed by a terminal
				// receipt.
				closedBound(t, terminal, 8)
			}
			s, err := inspect(t, map[string]ResumeResult{id: {Command: c, Status: PersistentStatus{Evidence: Evidence{CheckpointNetwork: proof}}}}, nil)
			if err != nil {
				t.Fatal("finished journal refused", err)
			}
			var names []string
			for name, f := range s.files {
				if !f.used {
					t.Fatalf("%s not bound", name)
				}
				names = append(names, name)
			}
			sort.Strings(names)
			want := 7
			if failure == "close" {
				want = 8
			}
			if len(names) != want {
				t.Fatalf("bound %v", names)
			}
		})
	}
}

// inventoryCheckpointNetworkResume stages the restricted warm resume's pool
// claim and journal in the retained root, as its writers leave them for a
// completed resume, binds prepared to the staged claim and returns the
// proof Resume publishes in the resumed evidence. The pool records are
// written by the pool's own file writer; the journal by
// checkpointDirectory, writeExclusive and checkpointRebindAndActivate.
func inventoryCheckpointNetworkResume(t *testing.T, root, owner string, resume ResumeCommand, prepared *PersistentOwnership) *CheckpointNetworkEvidence {
	t.Helper()
	id := resume.Identity.OperationID
	source := resume.Manifest.Network
	slot := source.Config.Slot%persistentNetworkSlots + 1
	a := persistentPoolAddresses(slot)
	staged := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: slot, Owner: recoveryOwner(*prepared), Uplink: "eth0", CreatedAt: prepared.PreparedAtUTC.Add(-time.Second), HostPolicySHA256: strings.Repeat("c", 64), NamespacePolicySHA256: strings.Repeat("d", 64), HostIfIndex: 13, InnerIfIndex: 2, TapIfIndex: 3, NamespaceDevice: prepared.Namespace.Device, NamespaceInode: prepared.Namespace.Inode, TapMAC: "06:11:22:33:44:66"}
	for _, phase := range []string{"intent", "staged", "activation-intent", "active"} {
		v := staged
		if phase == "intent" {
			v = poolBase(staged)
		}
		if e := writePool(root, "."+phase+".json", v); e != nil {
			t.Fatal(e)
		}
	}
	raw, _ := json.Marshal(staged)
	prepared.NetworkClaimSHA256 = generationDigest(raw)
	stage := PersistentNetworkStage{GatewayMAC: staged.TapMAC, Version: 1, OperationID: id, ClaimSHA256: prepared.NetworkClaimSHA256, Config: a.PersistentNetworkConfig}
	target := guestprotocol.NetworkConfig{Slot: slot, GuestCIDR: a.GuestCIDR, Gateway: a.Gateway, MAC: a.MAC, GatewayMAC: stage.GatewayMAC}
	q := guestprotocol.NetworkRebindRequest{Version: 1, ResumeOperationID: id, ResumeCommandSHA256: resume.SHA256(), RuntimeID: id, GuestBootID: resume.Manifest.Source.GuestBootID, AgentEpoch: source.AgentEpoch, Generation: source.RebindSequence + 1, ClaimSHA256: stage.ClaimSHA256, SourceConfig: source.Config, TargetConfig: target}
	dir, e := checkpointDirectory(filepath.Join(root, "fleet", owner), checkpointNetworkFamily)
	if e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(dir, id+".request.json", checkpointNetworkIntent{1, resume.ManifestSHA256, stage, q}); e != nil {
		t.Fatal(e)
	}
	ack := guestprotocol.NetworkRebindResult{Version: 1, RequestSHA256: q.SHA256(), GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, Generation: q.Generation, Observed: guestprotocol.NetworkObservation{IfIndex: source.IfIndex, Config: target, Up: true, IPv6Disabled: true, DNS: "1.1.1.1"}}
	proof, e := checkpointRebindAndActivate(context.Background(), CheckpointNetworkEvidence{Version: 1, Stage: stage, Request: q}, source.IfIndex,
		func(context.Context) error { return nil },
		func(_ context.Context, r guestprotocol.Request) (guestprotocol.Response, error) {
			return guestprotocol.Response{Version: 1, ID: r.ID, Network: &ack}, nil
		},
		func(r guestprotocol.NetworkRebindResult) error { return writeExclusive(dir, id+".ack.json", r) },
		func(_ context.Context, s PersistentNetworkStage) (PersistentNetworkActivation, error) {
			return PersistentNetworkActivation{Version: 1, Stage: s}, nil
		},
		func(v CheckpointNetworkEvidence) error { return writeExclusive(dir, id+".active.json", v) })
	if e != nil || !checkpointNetworkProofValid(resume, *proof) {
		t.Fatal("rebind fixture", e)
	}
	return proof
}

// inventoryCheckpointNetworkPartial stages a restricted warm resume's pool
// claim with the given pool phases and writes only its journal request, as
// a resume that stopped after prepareCheckpointNetwork leaves them: Resume
// stages the claim, writes the request and only then prepares the runtime;
// Close may later release the staged claim. It binds prepared to the
// staged claim. The records are written by writePool, checkpointDirectory
// and writeExclusive.
func inventoryCheckpointNetworkPartial(t *testing.T, root, owner string, resume ResumeCommand, prepared *PersistentOwnership, phases ...string) {
	t.Helper()
	id := resume.Identity.OperationID
	source := resume.Manifest.Network
	slot := source.Config.Slot%persistentNetworkSlots + 1
	a := persistentPoolAddresses(slot)
	staged := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: slot, Owner: recoveryOwner(*prepared), Uplink: "eth0", CreatedAt: prepared.PreparedAtUTC.Add(-time.Second), HostPolicySHA256: strings.Repeat("c", 64), NamespacePolicySHA256: strings.Repeat("d", 64), HostIfIndex: 13, InnerIfIndex: 2, TapIfIndex: 3, NamespaceDevice: prepared.Namespace.Device, NamespaceInode: prepared.Namespace.Inode, TapMAC: "06:11:22:33:44:66"}
	for _, phase := range phases {
		v := staged
		if phase == "intent" {
			v = poolBase(staged)
		}
		if e := writePool(root, "."+phase+".json", v); e != nil {
			t.Fatal(e)
		}
	}
	raw, _ := json.Marshal(staged)
	prepared.NetworkClaimSHA256 = generationDigest(raw)
	stage := PersistentNetworkStage{GatewayMAC: staged.TapMAC, Version: 1, OperationID: id, ClaimSHA256: prepared.NetworkClaimSHA256, Config: a.PersistentNetworkConfig}
	target := guestprotocol.NetworkConfig{Slot: slot, GuestCIDR: a.GuestCIDR, Gateway: a.Gateway, MAC: a.MAC, GatewayMAC: stage.GatewayMAC}
	q := guestprotocol.NetworkRebindRequest{Version: 1, ResumeOperationID: id, ResumeCommandSHA256: resume.SHA256(), RuntimeID: id, GuestBootID: resume.Manifest.Source.GuestBootID, AgentEpoch: source.AgentEpoch, Generation: source.RebindSequence + 1, ClaimSHA256: stage.ClaimSHA256, SourceConfig: source.Config, TargetConfig: target}
	if !checkpointNetworkRequestValid(resume, stage, q) {
		t.Fatal("invalid request fixture")
	}
	dir, e := checkpointDirectory(filepath.Join(root, "fleet", owner), checkpointNetworkFamily)
	if e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(dir, id+".request.json", checkpointNetworkIntent{1, resume.ManifestSHA256, stage, q}); e != nil {
		t.Fatal(e)
	}
}

// A real retained root holding a launched, never-acknowledged restricted
// warm resume with a recorded ordinary terminal recovery (CKP-106). Its
// journal holds only the request, and its pool set is the staged claim the
// recovery's drain released (drainRecoveryResources, recordNetworkReleased).
// The terminal receipt closes the resume, so the partial journal and the
// released set are bound to it: the root is accepted, the graph replays
// byte-identically and inspection changes no byte. An unreleased set is not
// what the drain leaves and refuses restore_network_record; a launched
// resume without its request refuses checkpoint_network_record.
func TestRebootInventoryCheckpointNetworkTerminalResumeBound(t *testing.T) {
	for _, tc := range []struct {
		name    string
		phases  []string
		journal bool
		reason  string
		path    string
	}{
		{"released", []string{"intent", "staged", "released"}, true, "", ""},
		{"unreleased", []string{"intent", "staged"}, true, RecoveryRefusalRestoreNetworkRecord, "pool:staged"},
		{"released_without_journal", []string{"intent", "staged", "released"}, false, RecoveryRefusalCheckpointNetworkRecord, "request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inventoryFixtureRestricted = true
			t.Cleanup(func() { inventoryFixtureRestricted = false })
			f := newOrdinaryResumeInventory(t, ordinaryInventoryOptions{network: tc.phases})
			q := f.q
			root := q.FleetProfile.Workspace
			owner := q.Owners[0].OwnerOperationID
			base := "fleet/" + owner + "/"
			id := f.id()
			for _, name := range []string{"fleet", "fleet/" + owner, "persistent-network"} {
				if e := os.Chown(filepath.Join(root, name), 0, 0); e != nil {
					t.Fatal(e)
				}
			}
			q.Root.Components[len(q.Root.Components)-1] = inventoryComponent(t, root)
			if !tc.journal {
				if e := os.RemoveAll(filepath.Join(root, "fleet", owner, checkpointNetworkFamily)); e != nil {
					t.Fatal(e)
				}
			}
			before := restoreTreeDigest(t, root)
			graph, err := InspectRecoveryInventory(context.Background(), q)
			if restoreTreeDigest(t, root) != before {
				t.Fatal("inspection changed the root")
			}
			if tc.reason != "" {
				path := checkpointNetworkPath(owner, id, tc.path)
				if strings.HasPrefix(tc.path, "pool:") {
					path = restorePoolPath(id, strings.TrimPrefix(tc.path, "pool:"))
				}
				checkpointNetworkRefusal(t, err, tc.reason, path)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !graph.Valid() {
				t.Fatal("invalid graph")
			}
			second, err := InspectRecoveryInventory(context.Background(), q)
			if err != nil || second.SHA256() != graph.SHA256() {
				t.Fatal("read-only replay differs", err)
			}
			kinds := map[string]string{}
			for _, n := range graph.Nodes {
				kinds[n.Path] = n.Kind
				if (strings.HasPrefix(n.Path, base+checkpointNetworkFamily+"/") || strings.HasPrefix(n.Path, "persistent-network/"+id+".")) && n.OwnerOperationID != owner {
					t.Fatalf("%s owner %q", n.Path, n.OwnerOperationID)
				}
			}
			for name, kind := range map[string]string{
				checkpointNetworkPath(owner, id, "request"): "intent",
				restorePoolPath(id, "intent"):               "network",
				restorePoolPath(id, "staged"):               "network",
				restorePoolPath(id, "released"):             "network",
			} {
				if kinds[name] != kind {
					t.Fatalf("%s kind %q, want %q", name, kinds[name], kind)
				}
			}
			terminal := base + "persistent-checkpoints/" + id + ".ordinary-terminal.json"
			for _, e := range [][2]string{
				{checkpointNetworkPath(owner, id, "request"), base + "persistent-checkpoints/" + id + ".resume-intent.json"},
				{terminal, checkpointNetworkPath(owner, id, "request")},
				{terminal, restorePoolPath(id, "released")},
				{checkpointNetworkPath(owner, id, "request"), restorePoolPath(id, "staged")},
				{base + "persistent-ownership/" + id + ".prepared.json", restorePoolPath(id, "staged")},
				{restorePoolPath(id, "released"), restorePoolPath(id, "intent")},
			} {
				if !inventoryHasEdge(graph, "command_parent", e[0], e[1]) {
					t.Fatalf("missing edge %s > %s", e[0], e[1])
				}
			}
		})
	}
}

// checkpointNetworkWarmFixture is the real warm checkpoint fixture of a
// restricted owner: the source's ordinary pool set (released at suspend),
// the published checkpoint with its network snapshot, and the completed
// resume onto a staged claim with its whole journal.
func checkpointNetworkWarmFixture(t *testing.T) (RecoveryInventoryRequest, SuspendResult, ResumeResult) {
	t.Helper()
	inventoryFixtureRestricted = true
	t.Cleanup(func() { inventoryFixtureRestricted = false })
	q, suspended, resumed, _ := inventoryWarmFixture(t)
	root := q.FleetProfile.Workspace
	for _, name := range []string{"fleet", "fleet/" + q.Owners[0].OwnerOperationID, "persistent-network"} {
		if e := os.Chown(filepath.Join(root, name), 0, 0); e != nil {
			t.Fatal(e)
		}
	}
	q.Root.Components[len(q.Root.Components)-1] = inventoryComponent(t, root)
	return q, suspended, resumed
}

// A real retained root with a completed restricted warm resume is accepted
// (CKP-06 N2): the journal is bound to the resume and its stage-shaped set,
// the graph is valid and replays byte-identically, and inspection changes
// no byte. Each tampering of the writers' output refuses with its typed
// reason and path.
func TestRebootInventoryCheckpointNetworkWarmResumeRealRoot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, root, base, id string)
		reason string
		path   string
	}{
		{"accepted", nil, "", ""},
		{"journal_removed", func(t *testing.T, root, base, id string) {
			if e := os.RemoveAll(filepath.Join(root, base, checkpointNetworkFamily)); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalCheckpointNetworkRecord, "request"},
		{"proof_removed", func(t *testing.T, root, base, id string) {
			if e := os.Remove(filepath.Join(root, base, checkpointNetworkFamily, id+".active.json")); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalCheckpointNetworkRecord, "active"},
		{"proof_reencoded", func(t *testing.T, root, base, id string) {
			name := filepath.Join(root, base, checkpointNetworkFamily, id+".active.json")
			raw, e := os.ReadFile(name)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(name, append(raw, '\n'), 0600); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalCheckpointNetworkRecord, "active"},
		{"ack_torn", func(t *testing.T, root, base, id string) {
			if e := os.Truncate(filepath.Join(root, base, checkpointNetworkFamily, id+".ack.json"), 0); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalUnfinishedCheckpointNetwork, "ack"},
		{"foreign_record", func(t *testing.T, root, base, id string) {
			if e := os.WriteFile(filepath.Join(root, base, checkpointNetworkFamily, "foreign.json"), []byte("{}"), 0600); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalCheckpointNetworkRecord, "foreign"},
		{"set_without_staged", func(t *testing.T, root, base, id string) {
			// The stage-shaped set without its staged record: not a
			// writer state.
			if e := os.Remove(filepath.Join(root, "persistent-network", id+".staged.json")); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalRestoreNetworkRecord, "pool:activation-intent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, _, resumed := checkpointNetworkWarmFixture(t)
			root := q.FleetProfile.Workspace
			owner := q.Owners[0].OwnerOperationID
			base := "fleet/" + owner + "/"
			id := resumed.Command.Identity.OperationID
			if tc.change != nil {
				tc.change(t, root, base, id)
			}
			before := restoreTreeDigest(t, root)
			graph, err := InspectRecoveryInventory(context.Background(), q)
			if restoreTreeDigest(t, root) != before {
				t.Fatal("inspection changed the root")
			}
			if tc.change != nil {
				path := checkpointNetworkPath(owner, id, tc.path)
				switch {
				case tc.path == "foreign":
					path = base + checkpointNetworkFamily + "/foreign.json"
				case strings.HasPrefix(tc.path, "pool:"):
					path = restorePoolPath(id, strings.TrimPrefix(tc.path, "pool:"))
				}
				checkpointNetworkRefusal(t, err, tc.reason, path)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !graph.Valid() {
				t.Fatal("invalid graph")
			}
			second, err := InspectRecoveryInventory(context.Background(), q)
			if err != nil || second.SHA256() != graph.SHA256() {
				t.Fatal("read-only replay differs", err)
			}
			kinds := map[string]string{}
			for _, n := range graph.Nodes {
				kinds[n.Path] = n.Kind
				if (strings.HasPrefix(n.Path, base+checkpointNetworkFamily+"/") || strings.HasPrefix(n.Path, "persistent-network/")) && n.OwnerOperationID != owner {
					t.Fatalf("%s owner %q", n.Path, n.OwnerOperationID)
				}
			}
			for name, kind := range map[string]string{
				checkpointNetworkPath(owner, id, "request"): "intent",
				checkpointNetworkPath(owner, id, "ack"):     "result",
				checkpointNetworkPath(owner, id, "active"):  "result",
				restorePoolPath(id, "intent"):               "network",
				restorePoolPath(id, "staged"):               "network",
				restorePoolPath(id, "activation-intent"):    "network",
				restorePoolPath(id, "active"):               "network",
				restorePoolPath(owner, "intent"):            "network",
				restorePoolPath(owner, "active"):            "network",
				restorePoolPath(owner, "released"):          "network",
			} {
				if kinds[name] != kind {
					t.Fatalf("%s kind %q, want %q", name, kinds[name], kind)
				}
			}
			edges := map[string]bool{}
			for _, e := range graph.Edges {
				edges[e.From+">"+e.To] = true
			}
			for _, e := range []string{
				checkpointNetworkPath(owner, id, "request") + ">" + base + "persistent-checkpoints/" + id + ".resume-intent.json",
				base + "persistent-checkpoints/" + id + ".resumed.json>" + checkpointNetworkPath(owner, id, "active"),
				base + "persistent-ownership/" + id + ".prepared.json>" + restorePoolPath(id, "staged"),
				checkpointNetworkPath(owner, id, "active") + ">" + restorePoolPath(id, "active"),
			} {
				if !edges[e] {
					t.Fatalf("missing edge %s", e)
				}
			}
		})
	}
}
