package checkpointpublication

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func importFixture(t *testing.T) (Evidence, ImportBinding, ImportObservation, []byte, []byte) {
	t.Helper()
	f := newCrossHostFixture(t)
	e, files := publicationFixture()
	e.Local.Source.NodeID = f.m.Source.NodeID
	e.Local.Compatibility.HostID = f.m.Compatibility.HostID
	e.LocalManifestSHA256 = e.Local.SHA256()
	store := &fixtureStore{}
	pin, err := PublishCheckpoint(t.Context(), store, e, files)
	if err != nil {
		t.Fatal(err)
	}
	class, err := ClassFor(e.Local, e.KVMPlatformSHA256)
	if err != nil {
		t.Fatal(err)
	}
	id := func(v string) string { return strings.Repeat(v, 32) }
	h := classFixtureHash
	s := e.Local.Source
	b := ImportBinding{
		CheckpointID: e.Local.CheckpointID, LocalManifestSHA256: e.LocalManifestSHA256, DurableManifestSHA256: pin,
		SourceFenceSHA256: h("fence"), AttemptID: id("1"), OperationID: id("2"), CommandSHA256: h("import"),
		ProjectID: s.ProjectID, SuccessorID: id("3"), OwnerOperationID: id("4"), AssignmentID: id("5"), MachineGeneration: s.Generation + 1, AssignmentEpoch: 1,
		NodeID: f.target.Member.NodeID, HostID: f.target.Member.HostID, HostBootID: "cf5d1d46-ad16-49fa-9d81-1f54f1d49710", NodeGenerationSHA256: h("target generation"),
	}
	obs := ImportObservation{StoreMachineID: b.SuccessorID, StoreOwnerOperationID: b.OwnerOperationID, Target: f.target.Member, HostBootID: b.HostBootID, NodeGenerationSHA256: b.NodeGenerationSHA256, ObservedClass: class}
	dcm := store.objects[manifestKey(s.ProjectID, b.CheckpointID)]
	local := store.objects[localKey(s.ProjectID, b.CheckpointID)]
	return e, b, obs, dcm, local
}

func TestImportedIdentity(t *testing.T) {
	e, b, obs, dcm, local := importFixture(t)
	id := func(v string) string { return strings.Repeat(v, 32) }
	h := classFixtureHash
	s := e.Local.Source
	o := checkpoint.Ownership{Version: importFixtureOwnershipVersion, CheckpointID: b.CheckpointID, ManifestSHA256: b.LocalManifestSHA256, Revision: 1, Phase: "imported"}
	for _, version := range []int{1, 2, 3, 4} {
		stale := o
		stale.Version = version
		raw, err := json.Marshal(importRecord{1, b, e.Local.CreatedAt.Add(time.Minute)})
		if err != nil || CheckImportedIdentity(e, b, dcm, local, raw, obs, stale) != ErrImportIdentity {
			t.Fatal("accepted other ownership family", version)
		}
	}
	encode := func(binding ImportBinding) []byte {
		t.Helper()
		raw, err := json.Marshal(importRecord{1, binding, e.Local.CreatedAt.Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	record := encode(b)
	check := func(o checkpoint.Ownership, obs ImportObservation) error {
		return CheckImportedIdentity(e, b, dcm, local, record, obs, o)
	}
	if err := check(o, obs); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ImportBinding, *ImportObservation){
		"source node": func(x *ImportBinding, y *ImportObservation) { x.NodeID = s.NodeID; y.Target.NodeID = x.NodeID },
		"source machine ID digest": func(x *ImportBinding, y *ImportObservation) {
			x.HostID = e.Local.Compatibility.HostID
			y.Target.HostID = x.HostID
		},
		"source machine": func(x *ImportBinding, y *ImportObservation) {
			x.SuccessorID = s.MachineID
			y.StoreMachineID = x.SuccessorID
		},
		"reused suspend owner": func(x *ImportBinding, y *ImportObservation) {
			x.OwnerOperationID = s.SuspendOperationID
			y.StoreOwnerOperationID = x.OwnerOperationID
		},
		"source owner": func(x *ImportBinding, y *ImportObservation) {
			x.OwnerOperationID = s.DiskOwnerOperationID
			y.StoreOwnerOperationID = x.OwnerOperationID
		},
		"zero boot": func(x *ImportBinding, y *ImportObservation) {
			x.HostBootID = "00000000-0000-0000-0000-000000000000"
			y.HostBootID = x.HostBootID
		},
		"reserved boot": func(x *ImportBinding, y *ImportObservation) {
			x.HostBootID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
			y.HostBootID = x.HostBootID
		},
		"source boot": func(x *ImportBinding, y *ImportObservation) {
			x.HostBootID = e.Local.Compatibility.HostBootID
			y.HostBootID = x.HostBootID
		},
		"source generation": func(x *ImportBinding, y *ImportObservation) {
			x.NodeGenerationSHA256 = s.NodeGenerationSHA256
			y.NodeGenerationSHA256 = x.NodeGenerationSHA256
		},
		"source assignment": func(x *ImportBinding, y *ImportObservation) { x.AssignmentID = s.AssignmentID },
		"wrong store":       func(x *ImportBinding, y *ImportObservation) { y.StoreOwnerOperationID = id("9") },
		"wrong successor":   func(x *ImportBinding, y *ImportObservation) { y.StoreMachineID = id("8") },
		"wrong project":     func(x *ImportBinding, y *ImportObservation) { x.ProjectID = id("7") },
		"generation gap":    func(x *ImportBinding, y *ImportObservation) { x.MachineGeneration++ },
		"assignment epoch":  func(x *ImportBinding, y *ImportObservation) { x.AssignmentEpoch++ },
		"missing fence":     func(x *ImportBinding, y *ImportObservation) { x.SourceFenceSHA256 = "" },
		"wrong class":       func(x *ImportBinding, y *ImportObservation) { y.ObservedClass.HostKernel += " changed" },
	} {
		x, y := b, obs
		change(&x, &y)
		if err := CheckImportedIdentity(e, x, dcm, local, encode(x), y, o); err == nil {
			t.Error("accepted internally consistent substitution", name)
		}
	}
	for name, change := range map[string]func(*ImportBinding){
		"attempt":   func(x *ImportBinding) { x.AttemptID = id("8") },
		"operation": func(x *ImportBinding) { x.OperationID = id("8") },
		"command":   func(x *ImportBinding) { x.CommandSHA256 = h("other") },
		"fence":     func(x *ImportBinding) { x.SourceFenceSHA256 = h("other") },
		"DCM":       func(x *ImportBinding) { x.DurableManifestSHA256 = h("other") },
		"local":     func(x *ImportBinding) { x.LocalManifestSHA256 = h("other") },
	} {
		x := b
		change(&x)
		if CheckImportedIdentity(e, b, dcm, local, encode(x), obs, o) == nil {
			t.Error("accepted substituted record", name)
		}
	}
	for _, raw := range [][]byte{nil, bytes.Repeat([]byte("x"), maxImportRecordBytes+1), append(bytes.Clone(record), ' '), append([]byte(`{"version":1,`), record[1:]...), append([]byte(`{"unknown":0,`), record[1:]...)} {
		if CheckImportedIdentity(e, b, dcm, local, raw, obs, o) == nil {
			t.Error("noncanonical record")
		}
	}
	if CheckImportedIdentity(e, b, dcm, append(bytes.Clone(local), ' '), record, obs, o) == nil || CheckImportedIdentity(e, b, append(bytes.Clone(dcm), ' '), local, record, obs, o) == nil {
		t.Fatal("modified manifest")
	}
	obs.ClaimOperationID = id("6")
	obs.ClaimCommandSHA256 = h("claim")
	if check(o, obs) == nil {
		t.Fatal("claim evidence with unclaimed owner")
	}
	o.Phase = "resume_claimed"
	o.Revision = 2
	o.Resume = &checkpoint.ResumeIdentity{OperationID: obs.ClaimOperationID, CommandSHA256: obs.ClaimCommandSHA256, MachineGeneration: b.MachineGeneration, AssignmentID: b.AssignmentID, AssignmentEpoch: 1, NodeGenerationSHA256: b.NodeGenerationSHA256}
	if err := check(o, obs); err != nil {
		t.Fatal(err)
	}
	stale := obs
	stale.HostBootID = "187ff325-c21c-4bd0-8fd5-de050eb04e6d"
	if check(o, stale) != ErrImportIdentity {
		t.Fatal("claim after reboot")
	}
	stale = obs
	stale.ObservedClass.KVMPlatformSHA256 = h("other platform")
	if check(o, stale) != ErrClassMismatch {
		t.Fatal("class drift at claim")
	}
	o.Phase = "resume_running"
	o.Revision = 3
	o.Runtime = &checkpoint.RuntimeIdentity{OperationID: o.Resume.OperationID, CommandSHA256: o.Resume.CommandSHA256, HostBootID: b.HostBootID, PID: 42, StartTicks: 1, CgroupDevice: 2, CgroupInode: 3}
	if err := check(o, obs); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*checkpoint.Ownership){
		"v1":                     func(x *checkpoint.Ownership) { x.Version = 1 },
		"source exit":            func(x *checkpoint.Ownership) { x.SourceExit = &checkpoint.ExitProof{} },
		"phase":                  func(x *checkpoint.Ownership) { x.Phase = "imported" },
		"revision":               func(x *checkpoint.Ownership) { x.Revision++ },
		"source boot":            func(x *checkpoint.Ownership) { x.Runtime.HostBootID = e.Local.Compatibility.HostBootID },
		"source node generation": func(x *checkpoint.Ownership) { x.Resume.NodeGenerationSHA256 = s.NodeGenerationSHA256 },
		"foreign assignment":     func(x *checkpoint.Ownership) { x.Resume.AssignmentID = id("9") },
		"epoch":                  func(x *checkpoint.Ownership) { x.Resume.AssignmentEpoch++ },
		"generation":             func(x *checkpoint.Ownership) { x.Resume.MachineGeneration++ },
		"wrong command": func(x *checkpoint.Ownership) {
			x.Resume.CommandSHA256 = h("other")
			x.Runtime.CommandSHA256 = x.Resume.CommandSHA256
		},
		"runtime":         func(x *checkpoint.Ownership) { x.Runtime.StartTicks = 0 },
		"unrelated claim": func(x *checkpoint.Ownership) { x.Runtime.OperationID = id("8") },
	} {
		x, r, v := o, *o.Resume, *o.Runtime
		x.Resume, x.Runtime = &r, &v
		change(&x)
		if check(x, obs) != ErrImportIdentity {
			t.Error("accepted ownership mutant", name)
		}
	}
}
