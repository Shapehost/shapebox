package hostruntime

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"testing"
)

// Step 2 of docs/design/multi-generation-reboot-contract.md §7: the version 3
// data types exist and are well-formed-checked, and every gate refuses them.

func rebootV3Digest(c string) string { return strings.Repeat(c, 64) }

// rebootV3Member derives a second lane generation of the same boot from a
// member: only the helper (and, optionally, the cgroup) differs, which is
// exactly a helper upgrade (design F1).
func rebootV3Member(g HostGeneration, helper string) HostGeneration {
	g.HelperSHA256 = helper
	if g.Artifacts != nil {
		a := *g.Artifacts
		a.Helper = helper
		g.Artifacts = &a
	}
	if g.ResourceEnvelope != nil {
		r := *g.ResourceEnvelope
		r.NodeExecutableSHA256 = helper
		g.ResourceEnvelope = &r
	}
	return g
}

func rebootV3SortedSet(members ...HostGeneration) []HostGeneration {
	set := append([]HostGeneration(nil), members...)
	sort.Slice(set, func(i, j int) bool { return set[i].hash() < set[j].hash() })
	return set
}

type rebootV3Contract struct {
	Registration RecoveryRootRegistration `json:"registration"`
	Graph        RecoveryGraph            `json:"graph"`
	Retirement   RebootRetirementCommand  `json:"retirement"`
	Collection   RebootCollectionCommand  `json:"collection"`
}

const rebootV3Undelivered = "77777777777777777777777777777777"

// rebootV3Fixture is a well-formed version 3 contract built from the
// captured version 2 qualified lane: a two-member set (the captured member
// and a helper upgrade), a node transition binding, an undelivered claim,
// and the retirement and collection commands that bind them. Every
// structural rule holds; only the step 2 gates refuse it.
func rebootV3Fixture(t *testing.T) rebootV3Contract {
	t.Helper()
	g2, c2 := capturedLaneGraph(t)
	anchor := *g2.QualifiedGeneration
	upgraded := rebootV3Member(anchor, rebootV3Digest("9"))
	set := rebootV3SortedSet(anchor, upgraded)

	g := g2
	g.Version = RebootRegistrationVersion3
	g.QualifiedGeneration = nil
	g.QualifiedGenerations = set
	g.Nodes = append([]RecoveryGraphNode(nil), g2.Nodes...)
	for i := range g.Nodes {
		if g.Nodes[i].Kind == "ownership" {
			g.Nodes[i].Transition = &RecoveryTransitionBinding{OperationID: strings.Repeat("6", 32), Kind: RecoveryTransitionExecution, SourceGenerationSHA256: anchor.hash(), TargetGenerationSHA256: upgraded.hash(), TypedSHA256: rebootV3Digest("5")}
		}
	}
	owner := g.Owners[0].OwnerOperationID
	g.UndeliveredTransitions = []RecoveryUndeliveredTransition{{OwnerOperationID: owner, OperationID: rebootV3Undelivered, CheckpointID: strings.Repeat("8", 32), PriorOwnershipSHA256: rebootV3Digest("4"), ManifestSHA256: rebootV3Digest("3")}}

	r := c2.Registration
	r.Version = RebootRegistrationVersion3
	r.OldGenerations = set
	r.OldGenerationsSHA256 = RebootGenerationSetSHA256(set)
	r.GraphSHA256 = rebootHash("graph", g)

	c := c2
	c.Version = RebootRegistrationVersion3
	c.Registration = r
	c.RegistrationSHA256 = rebootHash("registration", r)
	c.UndeliveredOperationIDs = []string{rebootV3Undelivered}

	col := RebootCollectionCommand{Version: RebootRegistrationVersion3, OperationID: strings.Repeat("2", 32), ProjectID: c.ProjectID, MachineID: c.MachineID, SelectedOwnerIDs: c.SelectedOwnerIDs, SelectedOperationIDs: c.SelectedOperationIDs, OwnerSubgraphSHA256: RebootCollectionOwnerSubgraphSHA256(g, c.ProjectID, c.MachineID), Registration: r, RegistrationSHA256: c.RegistrationSHA256, Reservations: RebootCollectionReservations{Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{}}, IssuedAt: c.IssuedAt, StorageLossAcknowledged: true,
		CleanedTransition: &RebootCleanedTransitionBinding{OwnerOperationID: owner, ResumeOperationID: strings.Repeat("6", 32), CleanupOperationID: strings.Repeat("1", 32), ResultSHA256: rebootV3Digest("1"), RecordSHA256: rebootV3Digest("2")}}
	return rebootV3Contract{Registration: r, Graph: g, Retirement: c, Collection: col}
}

func requireRebootV3Refusal(t *testing.T, e error, artifact string) {
	t.Helper()
	var v *RebootVersionRefusal
	if !errors.As(e, &v) || v.Reason != RebootRefusalV3Unsupported || v.Artifact != artifact || !errors.Is(e, ErrInvalid) {
		t.Fatalf("want typed %s refusal of %s, got %v", RebootRefusalV3Unsupported, artifact, e)
	}
}

// TestRebootV3RefusedEverywhere is the step 2 gate table (design §7: "dropping
// a v3 gate makes TestRebootV3RefusedEverywhere fail"). The fixture is
// well-formed in every structural rule, so each refusal below is the gate's.
func TestRebootV3RefusedEverywhere(t *testing.T) {
	v3 := rebootV3Fixture(t)
	r, g, c, col := v3.Registration, v3.Graph, v3.Retirement, v3.Collection

	t.Run("fixture is well-formed", func(t *testing.T) {
		selected := map[string]bool{}
		for _, id := range c.SelectedOwnerIDs {
			selected[id] = true
		}
		if !r.wellFormed() || !g.wellFormed() || !r.boundTo(g) || !c.undeliveredOperationsBound(g, selected) || !col.version3VariantValid(g) {
			t.Fatal("version 3 fixture is not well-formed; the gates below would be untested")
		}
		if RebootGenerationSetSHA256(r.OldGenerations) == "" || r.OldGenerationsSHA256 == r.OldGenerationSHA256 {
			t.Fatal("set digest not in its own domain")
		}
	})
	t.Run("registration valid", func(t *testing.T) {
		if r.valid() || r.SHA256() != "" || r.ValidFor(g) {
			t.Fatal("version 3 registration accepted")
		}
	})
	t.Run("graph Valid", func(t *testing.T) {
		if g.Valid() || g.SHA256() != "" {
			t.Fatal("version 3 graph accepted")
		}
	})
	t.Run("commands ValidFor", func(t *testing.T) {
		if c.ValidFor(g) || c.SHA256For(g) != "" || col.ValidFor(g) || col.SHA256For(g) != "" {
			t.Fatal("version 3 command accepted")
		}
	})
	t.Run("strict graph decoder", func(t *testing.T) {
		raw, _ := json.Marshal(g)
		_, e := DecodeRecoveryGraph(bytes.NewReader(raw))
		requireRebootV3Refusal(t, e, "graph")
	})
	t.Run("registration and graph gate", func(t *testing.T) {
		g2, c2 := capturedLaneGraph(t)
		requireRebootV3Refusal(t, RebootV3Refusal(r, g), "registration")
		requireRebootV3Refusal(t, RebootV3Refusal(c2.Registration, g), "graph")
		if RebootV3Refusal(c2.Registration, g2) != nil {
			t.Fatal("version 2 refused by the version 3 gate")
		}
	})
	t.Run("retirement gate", func(t *testing.T) {
		g2, c2 := capturedLaneGraph(t)
		commandOnly := c2
		commandOnly.Version = RebootRegistrationVersion3
		requireRebootV3Refusal(t, RebootRetirementV3Refusal(commandOnly, g2), "retirement_command")
		registrationOnly := c2
		registrationOnly.Registration = r
		requireRebootV3Refusal(t, RebootRetirementV3Refusal(registrationOnly, g2), "registration")
		requireRebootV3Refusal(t, RebootRetirementV3Refusal(c2, g), "graph")
		if RebootRetirementV3Refusal(c2, g2) != nil {
			t.Fatal("version 2 retirement refused by the version 3 gate")
		}
	})
	t.Run("collection gate", func(t *testing.T) {
		gc, _, _, v1, _ := rebootCollectionContract(t)
		commandOnly := v1
		commandOnly.Version = RebootRegistrationVersion3
		requireRebootV3Refusal(t, RebootCollectionV3Refusal(commandOnly, gc), "collection_command")
		registrationOnly := v1
		registrationOnly.Registration = r
		requireRebootV3Refusal(t, RebootCollectionV3Refusal(registrationOnly, gc), "registration")
		requireRebootV3Refusal(t, RebootCollectionV3Refusal(v1, g), "graph")
		if RebootCollectionV3Refusal(v1, gc) != nil {
			t.Fatal("version 1 collection refused by the version 3 gate")
		}
	})
	t.Run("inventory request gate", func(t *testing.T) {
		g2, c2 := capturedLaneGraph(t)
		q := recoveryInventoryFromCommand(c2, g2)
		if q.v3Refusal() != nil || !q.validGenerationRole() {
			t.Fatal("version 2 request refused")
		}
		q.Version = RebootRegistrationVersion3
		q.OldGenerations = r.OldGenerations
		requireRebootV3Refusal(t, q.v3Refusal(), "inventory_request")
		if q.validGenerationRole() {
			t.Fatal("version 3 request has a valid generation role")
		}
	})
}

// TestRebootV3GenerationSetValidity is the design §4.1 set-validity table.
func TestRebootV3GenerationSetValidity(t *testing.T) {
	g2, _ := capturedLaneGraph(t)
	a := *g2.QualifiedGeneration
	b := rebootV3Member(a, rebootV3Digest("9"))
	c := rebootV3Member(a, rebootV3Digest("8"))
	foreign := func(mutate func(*HostGeneration)) HostGeneration {
		x := b
		mutate(&x)
		return x
	}
	five := []HostGeneration{a}
	for _, d := range []string{"5", "6", "7", "8"} {
		five = append(five, rebootV3Member(a, rebootV3Digest(d)))
	}
	cgroupOnly := a
	cgroupOnly.CgroupInode++
	if cgroupOnly.CgroupDevice == 0 {
		cgroupOnly.CgroupDevice, cgroupOnly.CgroupInode = 1, 2
	}
	cases := []struct {
		name   string
		anchor HostGeneration
		set    []HostGeneration
		want   string
	}{
		{"helper upgrade pair", a, rebootV3SortedSet(a, b), ""},
		{"either member anchors", b, rebootV3SortedSet(a, b), ""},
		{"three members", a, rebootV3SortedSet(a, b, c), ""},
		{"cgroup recreated with the helper", a, rebootV3SortedSet(a, foreign(func(x *HostGeneration) { x.CgroupDevice, x.CgroupInode = 7, 70 })), ""},
		{"empty", a, nil, RebootGenerationSetSize},
		{"one member is version 2's spelling", a, []HostGeneration{a}, RebootGenerationSetSize},
		{"five members exceed Q3 bound", a, rebootV3SortedSet(five...), RebootGenerationSetSize},
		{"invalid member", a, rebootV3SortedSet(a, foreign(func(x *HostGeneration) { x.BootID = "not-a-boot" })), RebootGenerationSetMember},
		{"descending", a, func() []HostGeneration { s := rebootV3SortedSet(a, b); return []HostGeneration{s[1], s[0]} }(), RebootGenerationSetOrder},
		{"duplicate", a, []HostGeneration{a, a}, RebootGenerationSetOrder},
		{"anchor outside set", a, rebootV3SortedSet(b, c), RebootGenerationSetAnchor},
		{"other boot", a, rebootV3SortedSet(a, foreign(func(x *HostGeneration) { x.BootID = "b0a6125a-cb90-4700-a5a9-fcc03f5e1243" })), RebootGenerationSetDivergent},
		{"other host", a, rebootV3SortedSet(a, foreign(func(x *HostGeneration) { x.MachineIDHash = rebootV3Digest("1") })), RebootGenerationSetDivergent},
		{"other kernel", a, rebootV3SortedSet(a, foreign(func(x *HostGeneration) { x.Kernel += "-other" })), RebootGenerationSetDivergent},
		{"other lane inode", a, rebootV3SortedSet(a, foreign(func(x *HostGeneration) { x.WorkspaceInode++ })), RebootGenerationSetDivergent},
		{"other profile", a, rebootV3SortedSet(a, foreign(func(x *HostGeneration) { x.ProfileSHA256 = rebootV3Digest("1") })), RebootGenerationSetDivergent},
		{"other cpu", a, rebootV3SortedSet(a, foreign(func(x *HostGeneration) { x.CPUIdentitySHA256 = rebootV3Digest("1") })), RebootGenerationSetDivergent},
		{"repeated helper (Q8)", a, rebootV3SortedSet(a, cgroupOnly), RebootGenerationSetHelper},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := rebootGenerationSetRefusal(tc.anchor, tc.set); got != tc.want {
				t.Fatalf("set validity %q, want %q", got, tc.want)
			}
			if tc.want == "" && RebootGenerationSetSHA256(tc.set) == "" {
				t.Fatal("valid set has no digest")
			}
		})
	}
	t.Run("lane binding (rule 2)", func(t *testing.T) {
		lane := g2.QualificationDirectories[0]
		if reason := rebootGraphGenerationSetRefusal(g2.FleetProfile, rebootV3SortedSet(a, b), lane); reason != "" {
			t.Fatal("lane-bound set refused", reason)
		}
		kernel := func(x HostGeneration) HostGeneration {
			art := *x.Artifacts
			art.Kernel = rebootV3Digest("1")
			x.Artifacts = &art
			return x
		}
		if reason := rebootGraphGenerationSetRefusal(g2.FleetProfile, rebootV3SortedSet(kernel(a), kernel(b)), lane); reason != RebootGenerationSetLane {
			t.Fatal("foreign artifacts bound the lane", reason)
		}
		other := lane
		other.Identity.Inode++
		if reason := rebootGraphGenerationSetRefusal(g2.FleetProfile, rebootV3SortedSet(a, b), other); reason != RebootGenerationSetLane {
			t.Fatal("foreign lane directory bound", reason)
		}
	})
	t.Run("transition lineage pair (#459 golden)", func(t *testing.T) {
		raw, e := os.ReadFile(multiGenerationGoldenPath)
		if e != nil {
			t.Fatal(e)
		}
		var l multiGenerationLineage
		if e = decode(raw, &l); e != nil {
			t.Fatal(e)
		}
		set := rebootV3SortedSet(l.SourceLane, l.TargetLane)
		for _, anchor := range []HostGeneration{l.SourceLane, l.TargetLane} {
			if reason := rebootGenerationSetRefusal(anchor, set); reason != "" {
				t.Fatal("transition pair is not a valid set", reason)
			}
		}
		if reason := rebootGraphGenerationSetRefusal(l.FleetProfile, set, l.LaneDirectory); reason != "" {
			t.Fatal("transition pair does not bind its lane", reason)
		}
		// A root (fleet-base) generation is never a set member (design §6).
		if reason := rebootGraphGenerationSetRefusal(l.FleetProfile, rebootV3SortedSet(l.SourceRoot, l.TargetRoot), l.LaneDirectory); reason == "" {
			t.Fatal("root generations accepted as lane members")
		}
	})
	t.Run("set digest domain", func(t *testing.T) {
		set := rebootV3SortedSet(a, b)
		h := RebootGenerationSetSHA256(set)
		if h == "" || h == a.hash() || h == b.hash() || h == rebootHash("generation", set) {
			t.Fatal("set digest not domain separated")
		}
		if RebootGenerationSetSHA256([]HostGeneration{a}) != "" || RebootGenerationSetSHA256([]HostGeneration{set[1], set[0]}) != "" {
			t.Fatal("non-canonical set has a digest")
		}
	})
}

// TestRebootV3ExactlyOneSpelling: a version 3 field in a version 1 or 2
// artifact is refused, and a version 3 artifact without a valid set (for
// example one member, version 2's only spelling) is malformed, never typed
// "unsupported" (design §4.1, §5.2).
func TestRebootV3ExactlyOneSpelling(t *testing.T) {
	v3 := rebootV3Fixture(t)
	g2, c2 := capturedLaneGraph(t)
	g1, c1, _ := rebootFixture()
	mustRefuse := func(t *testing.T, ok bool) {
		t.Helper()
		if ok {
			t.Fatal("second spelling accepted")
		}
	}
	t.Run("v3 registration with one member", func(t *testing.T) {
		r := v3.Registration
		r.OldGenerations = []HostGeneration{r.OldGeneration}
		r.OldGenerationsSHA256 = rebootHash("generation-set", r.OldGenerations)
		mustRefuse(t, r.wellFormed())
	})
	t.Run("v3 registration with wrong set digest", func(t *testing.T) {
		r := v3.Registration
		r.OldGenerationsSHA256 = r.OldGenerationSHA256
		mustRefuse(t, r.wellFormed())
	})
	t.Run("v3 graph with one member is malformed, not typed", func(t *testing.T) {
		g := v3.Graph
		g.QualifiedGenerations = g.QualifiedGenerations[:1]
		mustRefuse(t, g.wellFormed())
		raw, _ := json.Marshal(g)
		_, e := DecodeRecoveryGraph(bytes.NewReader(raw))
		var v *RebootVersionRefusal
		if e == nil || errors.As(e, &v) {
			t.Fatal("malformed version 3 graph not refused as malformed", e)
		}
	})
	for name, mutate := range map[string]func(*RecoveryRootRegistration){
		"v2 with set":          func(r *RecoveryRootRegistration) { r.OldGenerations = v3.Registration.OldGenerations },
		"v2 with empty set":    func(r *RecoveryRootRegistration) { r.OldGenerations = []HostGeneration{} },
		"v2 with set digest":   func(r *RecoveryRootRegistration) { r.OldGenerationsSHA256 = v3.Registration.OldGenerationsSHA256 },
		"v3 with fleet role":   func(r *RecoveryRootRegistration) { *r = v3.Registration; r.GenerationWorkspaceRole = "" },
		"v1 role with version": func(r *RecoveryRootRegistration) { r.Version, r.GenerationWorkspaceRole = 1, RecoveryQualificationLane },
	} {
		t.Run("registration "+name, func(t *testing.T) {
			r := c2.Registration
			mutate(&r)
			mustRefuse(t, r.wellFormed())
		})
	}
	t.Run("v1 registration with set", func(t *testing.T) {
		r := c1.Registration
		r.OldGenerations = v3.Registration.OldGenerations
		mustRefuse(t, r.wellFormed())
	})
	for name, mutate := range map[string]func(*RecoveryGraph){
		"v2 graph with set":         func(g *RecoveryGraph) { g.QualifiedGenerations = v3.Graph.QualifiedGenerations },
		"v2 graph with empty set":   func(g *RecoveryGraph) { g.QualifiedGenerations = []HostGeneration{} },
		"v2 graph with undelivered": func(g *RecoveryGraph) { g.UndeliveredTransitions = v3.Graph.UndeliveredTransitions },
		"v2 graph with transition":  func(g *RecoveryGraph) { g.Nodes = v3.Graph.Nodes },
		"v3 graph keeps single":     func(g *RecoveryGraph) { *g = v3.Graph; q := *g2.QualifiedGeneration; g.QualifiedGeneration = &q },
	} {
		t.Run(name, func(t *testing.T) {
			g := g2
			mutate(&g)
			mustRefuse(t, g.wellFormed())
		})
	}
	t.Run("v1 graph with transition", func(t *testing.T) {
		g := g1
		g.Nodes = append([]RecoveryGraphNode(nil), g1.Nodes...)
		g.Nodes[len(g.Nodes)-1].Transition = v3.Graph.Nodes[1].Transition
		mustRefuse(t, g.wellFormed())
	})
	t.Run("v1/v2 command with undelivered list", func(t *testing.T) {
		for _, c := range []RebootRetirementCommand{c1, c2} {
			c.UndeliveredOperationIDs = []string{}
			gg := g1
			if c.Version == 2 {
				gg = g2
			}
			mustRefuse(t, c.ValidFor(gg))
		}
	})
	t.Run("v1/v2 collection with cleaned transition", func(t *testing.T) {
		gc, _, _, v1, _ := rebootCollectionContract(t)
		v1.CleanedTransition = v3.Collection.CleanedTransition
		mustRefuse(t, v1.ValidFor(gc))
		gCleaned, v2 := rebootGoldenCleanedCollection(t)
		v2.CleanedTransition = v3.Collection.CleanedTransition
		mustRefuse(t, v2.ValidFor(gCleaned))
	})
	t.Run("v1/v2 inventory request with v3 fields", func(t *testing.T) {
		q := recoveryInventoryFromCommand(c2, g2)
		q.OldGenerations = v3.Registration.OldGenerations
		mustRefuse(t, q.validGenerationRole())
		q = recoveryInventoryFromCommand(c1, g1)
		q.UndeliveredTransitions = v3.Graph.UndeliveredTransitions
		mustRefuse(t, q.validGenerationRole())
	})
}

// TestRebootV3StructuralRules pins the version 3 graph, command and
// collection rules that the gates currently mask (each mutation is refused
// by wellFormed or the variant rule itself, not only by the gate).
func TestRebootV3StructuralRules(t *testing.T) {
	base := rebootV3Fixture(t)
	members := base.Graph.QualifiedGenerations
	for name, mutate := range map[string]func(*RecoveryGraph){
		"transition same generations": func(g *RecoveryGraph) {
			tr := *g.Nodes[1].Transition
			tr.TargetGenerationSHA256 = tr.SourceGenerationSHA256
			g.Nodes[1].Transition = &tr
		},
		"transition non-member": func(g *RecoveryGraph) {
			tr := *g.Nodes[1].Transition
			tr.TargetGenerationSHA256 = rebootV3Digest("1")
			g.Nodes[1].Transition = &tr
		},
		"transition unknown kind": func(g *RecoveryGraph) {
			tr := *g.Nodes[1].Transition
			tr.Kind = "terminal"
			g.Nodes[1].Transition = &tr
		},
		"transition bad digest": func(g *RecoveryGraph) {
			tr := *g.Nodes[1].Transition
			tr.TypedSHA256 = "x"
			g.Nodes[1].Transition = &tr
		},
		"undelivered unknown owner": func(g *RecoveryGraph) { g.UndeliveredTransitions[0].OwnerOperationID = strings.Repeat("9", 32) },
		"undelivered is a route": func(g *RecoveryGraph) {
			g.UndeliveredTransitions[0].OperationID = g.Owners[0].OwnerOperationID
		},
		"undelivered named by a path": func(g *RecoveryGraph) {
			g.UndeliveredTransitions[0].OperationID = strings.Repeat("a", 32)[:31] + "b"
			g.Nodes[1].Path = "fleet/" + g.Owners[0].OwnerOperationID + "/.publish-" + g.UndeliveredTransitions[0].OperationID + ".transition-execution.json.tmp"
		},
		"two undelivered for one owner": func(g *RecoveryGraph) {
			second := g.UndeliveredTransitions[0]
			second.OperationID = strings.Repeat("8", 31) + "9"
			g.UndeliveredTransitions = append(g.UndeliveredTransitions, second)
		},
		"undelivered bad digest": func(g *RecoveryGraph) { g.UndeliveredTransitions[0].ManifestSHA256 = "" },
		"set not canonical":      func(g *RecoveryGraph) { g.QualifiedGenerations = []HostGeneration{members[1], members[0]} },
	} {
		t.Run("graph "+name, func(t *testing.T) {
			v3 := rebootV3Fixture(t)
			g := v3.Graph
			g.Nodes = append([]RecoveryGraphNode(nil), g.Nodes...)
			g.UndeliveredTransitions = append([]RecoveryUndeliveredTransition(nil), g.UndeliveredTransitions...)
			if g.Nodes[1].Transition == nil {
				t.Fatal("fixture node 1 lost its transition binding")
			}
			mutate(&g)
			if g.wellFormed() {
				t.Fatal("malformed version 3 graph is well-formed")
			}
		})
	}
	selected := map[string]bool{base.Graph.Owners[0].OwnerOperationID: true}
	for name, ids := range map[string][]string{"missing": nil, "empty": {}, "extra": {rebootV3Undelivered, strings.Repeat("6", 32)}, "foreign": {strings.Repeat("6", 32)}} {
		t.Run("command undelivered "+name, func(t *testing.T) {
			c := base.Retirement
			c.UndeliveredOperationIDs = ids
			if c.undeliveredOperationsBound(base.Graph, selected) {
				t.Fatal("undelivered list not exact")
			}
		})
	}
	t.Run("command undelivered unselected owner", func(t *testing.T) {
		if base.Retirement.undeliveredOperationsBound(base.Graph, map[string]bool{}) {
			t.Fatal("undelivered operation of an unselected owner bound")
		}
	})
	for name, mutate := range map[string]func(*RebootCollectionCommand){
		"no variant":       func(c *RebootCollectionCommand) { c.CleanedTransition = nil },
		"two variants":     func(c *RebootCollectionCommand) { c.RetirementOperationID = strings.Repeat("3", 32) },
		"held reservation": func(c *RebootCollectionCommand) { c.Reservations.MachineDiskMiB = 1 },
		"other owner": func(c *RebootCollectionCommand) {
			b := *c.CleanedTransition
			b.OwnerOperationID = strings.Repeat("9", 32)
			c.CleanedTransition = &b
		},
		"operation is clean": func(c *RebootCollectionCommand) { c.OperationID = c.CleanedTransition.CleanupOperationID },
		"bad record digest": func(c *RebootCollectionCommand) {
			b := *c.CleanedTransition
			b.RecordSHA256 = "x"
			c.CleanedTransition = &b
		},
	} {
		t.Run("collection "+name, func(t *testing.T) {
			c := rebootV3Fixture(t).Collection
			mutate(&c)
			if c.version3VariantValid(base.Graph) {
				t.Fatal("malformed version 3 collection variant accepted")
			}
		})
	}
	t.Run("collection retirement variant", func(t *testing.T) {
		c := base.Collection
		c.CleanedTransition = nil
		c.RetirementOperationID, c.RetirementCommandSHA256, c.RetirementResultSHA256 = strings.Repeat("3", 32), rebootV3Digest("a"), rebootV3Digest("b")
		c.Reservations = RebootCollectionReservations{MachineDiskMiB: 8192, Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{}}
		if !c.version3VariantValid(base.Graph) {
			t.Fatal("retirement variant refused by its own rule")
		}
	})
}

// TestRebootV3StrictCanonicalDecoding: every version 3 type decodes strictly
// (unknown fields refused) and round-trips byte-identically; the strict graph
// decoder refuses non-canonical bytes before the version gate.
func TestRebootV3StrictCanonicalDecoding(t *testing.T) {
	v3 := rebootV3Fixture(t)
	raw, e := json.Marshal(v3)
	if e != nil {
		t.Fatal(e)
	}
	var back rebootV3Contract
	if e = decode(raw, &back); e != nil {
		t.Fatal("strict decode of version 3 contract", e)
	}
	again, _ := json.Marshal(back)
	if !bytes.Equal(raw, again) {
		t.Fatal("version 3 contract does not round-trip byte-identically")
	}
	if rebootHash("registration", back.Registration) != rebootHash("registration", v3.Registration) || rebootHash("graph", back.Graph) != rebootHash("graph", v3.Graph) {
		t.Fatal("round trip changed digests")
	}
	for _, field := range []string{`"old_generations":`, `"old_generations_sha256":`, `"qualified_generations":`, `"undelivered_transitions":`, `"transition":`, `"undelivered_operation_ids":`, `"cleaned_transition":`} {
		if !strings.Contains(string(raw), field) {
			t.Fatal("version 3 field not encoded", field)
		}
	}
	for name, mutate := range map[string]func(string) string{
		"unknown binding field": func(s string) string { return strings.Replace(s, `"typed_sha256":`, `"extra":1,"typed_sha256":`, 1) },
		"unknown claim field": func(s string) string {
			return strings.Replace(s, `"manifest_sha256":`, `"extra":1,"manifest_sha256":`, 1)
		},
		"unknown registration item": func(s string) string {
			return strings.Replace(s, `"old_generations_sha256":`, `"old_generation_set":[],"old_generations_sha256":`, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var out rebootV3Contract
			if decode([]byte(mutate(string(raw))), &out) == nil {
				t.Fatal("unknown field accepted")
			}
		})
	}
	graphRaw, _ := json.Marshal(v3.Graph)
	for name, mutate := range map[string]func(string) string{
		"whitespace": func(s string) string { return " " + s },
		"unknown field": func(s string) string {
			return strings.Replace(s, `"qualified_generations":`, `"x":1,"qualified_generations":`, 1)
		},
		"inner whitespace": func(s string) string { return strings.Replace(s, `"version":3`, `"version": 3`, 1) },
		"duplicate key":    func(s string) string { return strings.Replace(s, `"version":3`, `"version":3,"version":3`, 1) },
	} {
		t.Run("graph decoder "+name, func(t *testing.T) {
			_, e := DecodeRecoveryGraph(strings.NewReader(mutate(string(graphRaw))))
			var v *RebootVersionRefusal
			if e == nil || errors.As(e, &v) {
				t.Fatal("non-canonical version 3 graph reached the version gate", e)
			}
		})
	}
	// A version 2 graph decoded from bytes that carry an explicit empty
	// version 3 list is not canonical: there is exactly one spelling.
	g2, _ := capturedLaneGraph(t)
	raw2, _ := json.Marshal(g2)
	withEmpty := strings.Replace(string(raw2), `"fleet_profile_sha256":`, `"qualified_generations":[],"fleet_profile_sha256":`, 1)
	if _, e := DecodeRecoveryGraph(strings.NewReader(withEmpty)); e == nil {
		t.Fatal("version 2 graph with an empty version 3 list accepted")
	}
}

const rebootV3ContractGoldenPath = "testdata/reboot-v3-contract.json"

// TestRebootV3ContractGolden pins the well-formed version 3 contract that the
// PostgreSQL gate tests submit and emulate (internal/machines reads it).
// Regenerate with AGENTS_CLOUD_UPDATE_GOLDEN=1 when the fixture changes.
func TestRebootV3ContractGolden(t *testing.T) {
	v3 := rebootV3Fixture(t)
	raw, e := json.MarshalIndent(v3, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	raw = append(raw, '\n')
	if os.Getenv("AGENTS_CLOUD_UPDATE_GOLDEN") == "1" {
		if e = os.WriteFile(rebootV3ContractGoldenPath, raw, 0644); e != nil {
			t.Fatal(e)
		}
	}
	golden, e := os.ReadFile(rebootV3ContractGoldenPath)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(golden, raw) {
		t.Fatal("version 3 contract golden changed")
	}
	var back rebootV3Contract
	if e = decode(golden, &back); e != nil || !back.Registration.wellFormed() || !back.Graph.wellFormed() || !back.Registration.boundTo(back.Graph) {
		t.Fatal("golden version 3 contract is not well-formed", e)
	}
}
