package nodeteardown

import (
	"encoding/json"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestPairedAssignmentsMatch(t *testing.T) {
	a := hostruntime.RecoveryOwnerClaim{OwnerOperationID: "a", ProjectID: "p", MachineID: "machine"}
	b := hostruntime.RecoveryOwnerClaim{OwnerOperationID: "b", ProjectID: "other", MachineID: "source"}
	c := hostruntime.RecoveryOwnerClaim{OwnerOperationID: "c", ProjectID: "third", MachineID: "warm"}
	v := inventoryPreview{NodeID: "node", InstallPlanSHA256: "plan", Owners: []hostruntime.RecoveryOwnerClaim{a, b, c}}
	command := FileSHA256([]byte("assignment"))
	gen := v.OldGeneration.SHA256()
	records := []hostruntime.TeardownTerminal{
		{OwnerOperationID: "a", HeadOperationID: "restart", OrdinaryCommandSHA256: command},
		{OwnerOperationID: "b", HeadOperationID: "b", OrdinaryCommandSHA256: command},
		{OwnerOperationID: "c", ProjectID: "third", MachineID: "warm", NodeID: "node", GenerationSHA256: gen},
	}
	match := func(pin string, journal ...hostruntime.RecoveryOwnerClaim) bool {
		return pairedAssignmentsMatch(v, journal, records, pin)
	}
	set := inventoryAssignments{Kind: "shapebox-teardown-ordinary-assignments-v1", NodeID: "node", InstallPlanSHA256: "plan", GenerationSHA256: gen,
		Owners: []inventoryAssignment{{OwnerOperationID: "a", ProjectID: "p", MachineID: "machine", HeadOperationID: "restart", CommandSHA256: command}}}
	hash := func(set inventoryAssignments) string {
		b, err := json.Marshal(set)
		if err != nil {
			t.Fatal(err)
		}
		return FileSHA256(b)
	}
	pin := hash(set)
	if !match(pin, b) || match("", b) || match(pin) || match(pin, a, b) || match(pin, b, b) || !match("", a, b) {
		t.Fatal("wrong assignment coverage")
	}
	for name, mutate := range map[string]func(*inventoryAssignments){
		"kind":         func(s *inventoryAssignments) { s.Kind = "other" },
		"node":         func(s *inventoryAssignments) { s.NodeID = "elsewhere" },
		"installation": func(s *inventoryAssignments) { s.InstallPlanSHA256 = "old" },
		"generation":   func(s *inventoryAssignments) { s.GenerationSHA256 = "old" },
		"owner":        func(s *inventoryAssignments) { s.Owners[0].OwnerOperationID = "restart" },
		"project":      func(s *inventoryAssignments) { s.Owners[0].ProjectID = "other" },
		"machine":      func(s *inventoryAssignments) { s.Owners[0].MachineID = "source" },
		"head":         func(s *inventoryAssignments) { s.Owners[0].HeadOperationID = "a" },
		"command":      func(s *inventoryAssignments) { s.Owners[0].CommandSHA256 = FileSHA256(nil) },
		"extra":        func(s *inventoryAssignments) { s.Owners = append(s.Owners, s.Owners[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := set
			changed.Owners = []inventoryAssignment{set.Owners[0]}
			mutate(&changed)
			if match(hash(changed), b) {
				t.Fatal("wrong external assignment accepted")
			}
		})
	}
	records[0].OrdinaryCommandSHA256 = ""
	if match(pin, b) {
		t.Fatal("missing local command accepted")
	}
}
