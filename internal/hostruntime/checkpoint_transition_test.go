package hostruntime

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

func transitionFixture() (CheckpointTransitionPolicy, CheckpointTransitionEvidence) {
	now := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
	p := CheckpointTransitionPolicy{Version: 1, PolicyID: strings.Repeat("1", 32), Contract: CheckpointTransitionContract, SourceHelperSHA256: strings.Repeat("a", 64), TargetHelperSHA256: strings.Repeat("b", 64), AuditEvidenceSHA256: strings.Repeat("c", 64), AllowCgroupRecreation: true, NotBefore: now, ExpiresAt: now.Add(time.Hour)}
	g, _ := fixedGeneration(context.Background(), Profile{})
	shape := runtimeprofile.Legacy()
	envelope := envelopeFixture()
	g.RuntimeProfile = &shape
	g.RuntimeProfileSHA256 = shape.SHA256()
	g.ResourceEnvelope = &envelope
	g.HelperSHA256 = p.SourceHelperSHA256
	g.CgroupDevice = 2
	g.CgroupInode = 7
	g.PreflightPolicySHA256 = strings.Repeat("d", 64)
	g.Artifacts = &RuntimeArtifacts{Architecture: "amd64", Helper: p.SourceHelperSHA256, Firecracker: strings.Repeat("e", 64), Jailer: strings.Repeat("e", 64), Kernel: strings.Repeat("e", 64), RootFS: strings.Repeat("e", 64), DataDisk: strings.Repeat("e", 64), Initrd: strings.Repeat("e", 64)}
	_, manifest, _ := checkpointCommandFixture()
	comp := manifest.Compatibility
	comp.HostID = g.MachineIDHash
	comp.HostBootID = g.BootID
	comp.HostKernel = g.Kernel
	comp.CPUFingerprintSHA256 = g.CPUIdentitySHA256
	lane := g
	lane.WorkspaceInode = 8
	lane.ProfileSHA256 = strings.Repeat("f", 64)
	source := CheckpointTransitionEnvironment{Root: g, Qualification: lane, RootToLaneBindingSHA256: strings.Repeat("1", 64), ProvenanceSHA256: strings.Repeat("2", 64), Compatibility: comp}
	raw, _ := json.Marshal(source)
	var target CheckpointTransitionEnvironment
	json.Unmarshal(raw, &target)
	for _, v := range []*HostGeneration{&target.Root, &target.Qualification} {
		v.HelperSHA256 = p.TargetHelperSHA256
		v.Artifacts.Helper = p.TargetHelperSHA256
		v.ResourceEnvelope.NodeExecutableSHA256 = p.TargetHelperSHA256
		v.CgroupInode = 9
	}
	target.ProvenanceSHA256 = strings.Repeat("3", 64)
	target.RootToLaneBindingSHA256 = strings.Repeat("4", 64)
	e := CheckpointTransitionEvidence{Version: 1, NodeID: "node", CheckpointID: strings.Repeat("5", 32), ManifestSHA256: manifest.SHA256(), ExpectedOwnershipSHA256: strings.Repeat("6", 64), PolicySHA256: p.SHA256(), Source: source, Target: target}
	transitionPins(&e)
	return p, e
}
func transitionPins(e *CheckpointTransitionEvidence) {
	e.SourceNodeGenerationSHA256 = e.Source.Qualification.hash()
	e.TargetNodeGenerationSHA256 = e.Target.Qualification.hash()
}
func TestCheckpointTransitionExactPairAndImmutableInputs(t *testing.T) {
	p, e := transitionFixture()
	before, _ := json.Marshal(e)
	h := e.SHA256()
	if ValidateCheckpointTransitionDiff(p, e) != nil || h == "" {
		t.Fatal("valid exact pair rejected")
	}
	after, _ := json.Marshal(e)
	if string(before) != string(after) || h != e.SHA256() {
		t.Fatal("historical input mutated")
	}
	p.AllowCgroupRecreation = false
	e.PolicySHA256 = p.SHA256()
	if ValidateCheckpointTransitionDiff(p, e) == nil {
		t.Fatal("unapproved cgroup recreation")
	}
	for _, g := range []*HostGeneration{&e.Target.Root, &e.Target.Qualification} {
		g.CgroupInode = e.Source.Root.CgroupInode
	}
	transitionPins(&e)
	if ValidateCheckpointTransitionDiff(p, e) != nil {
		t.Fatal("helper-only exact pair rejected")
	}
	p, e = transitionFixture()
	p.TargetHelperSHA256 = p.SourceHelperSHA256
	for _, g := range []*HostGeneration{&e.Target.Root, &e.Target.Qualification} {
		g.HelperSHA256 = p.TargetHelperSHA256
		g.Artifacts.Helper = p.TargetHelperSHA256
		g.ResourceEnvelope.NodeExecutableSHA256 = p.TargetHelperSHA256
	}
	e.PolicySHA256 = p.SHA256()
	transitionPins(&e)
	if ValidateCheckpointTransitionDiff(p, e) != nil {
		t.Fatal("explicit same-helper cgroup transition rejected")
	}
}
func TestCheckpointTransitionEveryGenerationField(t *testing.T) {
	// Every non-allowed top-level field is independently changed in both roles,
	// avoiding rejection solely because root/lane disagree.
	names := []string{"Version", "BootID", "MachineIDHash", "Architecture", "Kernel", "CPUIdentitySHA256", "ProfileSHA256", "WorkspaceDevice", "WorkspaceInode", "FilesystemType", "PreflightPolicySHA256", "RuntimeProfileSHA256", "Artifacts", "ResourceEnvelope", "RuntimeProfile"}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			p, e := transitionFixture()
			for _, g := range []*HostGeneration{&e.Target.Root, &e.Target.Qualification} {
				v := reflect.ValueOf(g).Elem().FieldByName(name)
				switch v.Kind() {
				case reflect.String:
					v.SetString(v.String() + "x")
				case reflect.Int, reflect.Int64:
					v.SetInt(v.Int() + 1)
				case reflect.Uint64:
					v.SetUint(v.Uint() + 1)
				case reflect.Pointer:
					v.SetZero()
				default:
					t.Fatal("unhandled generation field")
				}
			}
			transitionPins(&e)
			if ValidateCheckpointTransitionDiff(p, e) == nil {
				t.Fatal("prohibited generation drift accepted")
			}
		})
	}
}

// TestCheckpointTransitionValidDigestDrift closes a gap in
// TestCheckpointTransitionEveryGenerationField: appending "x" makes a digest
// field invalid, so e.Valid() rejects it before the diff rule runs (a mutant
// that clears PreflightPolicySHA256 in the diff still passes there). Here each
// digest changes to another valid digest, so only the diff can reject it. The
// chosen M5 W5 I.2 fix (b', docs/m5-transition-preflight-digest.md) keeps this
// rule strict.
func TestCheckpointTransitionValidDigestDrift(t *testing.T) {
	for _, name := range []string{"PreflightPolicySHA256", "ProfileSHA256"} {
		t.Run(name, func(t *testing.T) {
			p, e := transitionFixture()
			// Root and lane keep the same preflight digest but distinct profiles.
			values := []string{strings.Repeat("0", 64), strings.Repeat("0", 64)}
			if name == "ProfileSHA256" {
				values[1] = strings.Repeat("9", 64)
			}
			for i, g := range []*HostGeneration{&e.Target.Root, &e.Target.Qualification} {
				v := reflect.ValueOf(g).Elem().FieldByName(name)
				if v.String() == values[i] {
					t.Fatal("fixture already uses the drift value")
				}
				v.SetString(values[i])
			}
			transitionPins(&e)
			if !e.Valid() {
				t.Fatal("valid digest drift made the evidence invalid")
			}
			if ValidateCheckpointTransitionDiff(p, e) == nil {
				t.Fatal("prohibited valid digest drift accepted")
			}
		})
	}
}
func TestCheckpointTransitionArtifactEnvelopeAndCompatibilityFields(t *testing.T) {
	for _, name := range []string{"Architecture", "Firecracker", "Jailer", "Kernel", "RootFS", "DataDisk", "Initrd"} {
		t.Run("artifact_"+name, func(t *testing.T) {
			p, e := transitionFixture()
			for _, g := range []*HostGeneration{&e.Target.Root, &e.Target.Qualification} {
				reflect.ValueOf(g.Artifacts).Elem().FieldByName(name).SetString(strings.Repeat("9", 64))
			}
			transitionPins(&e)
			if ValidateCheckpointTransitionDiff(p, e) == nil {
				t.Fatal("artifact drift")
			}
		})
	}
	_, base := transitionFixture()
	typ := reflect.TypeOf(base.Target.Compatibility)
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		t.Run("compatibility_"+name, func(t *testing.T) {
			p, e := transitionFixture()
			v := reflect.ValueOf(&e.Target.Compatibility).Elem().FieldByName(name)
			v.SetString(v.String() + "x")
			if ValidateCheckpointTransitionDiff(p, e) == nil {
				t.Fatal("RAM compatibility drift")
			}
		})
	}
	for _, name := range []string{"Version", "HostTotalBytes", "Policy", "Fleet", "QualificationReserve", "Cgroups"} {
		t.Run("envelope_"+name, func(t *testing.T) {
			p, e := transitionFixture()
			for _, g := range []*HostGeneration{&e.Target.Root, &e.Target.Qualification} {
				v := reflect.ValueOf(g.ResourceEnvelope).Elem().FieldByName(name)
				v.SetZero()
			}
			transitionPins(&e)
			if ValidateCheckpointTransitionDiff(p, e) == nil {
				t.Fatal("envelope drift")
			}
		})
	}
}
func TestCheckpointTransitionMissingProvenancePolicyAndLaneRefused(t *testing.T) {
	changes := map[string]func(*CheckpointTransitionPolicy, *CheckpointTransitionEvidence){
		"historical_preimage":   func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) { e.Source.Root = HostGeneration{} },
		"historical_provenance": func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) { e.Source.ProvenanceSHA256 = "" },
		"current_provenance":    func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) { e.Target.ProvenanceSHA256 = "" },
		"binding": func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) {
			e.Source.RootToLaneBindingSHA256 = ""
		},
		"lane_alias": func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) {
			e.Target.Qualification = e.Target.Root
		},
		"wrong_source_pin": func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) {
			e.SourceNodeGenerationSHA256 = strings.Repeat("9", 64)
		},
		"wrong_target_pin": func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) {
			e.TargetNodeGenerationSHA256 = strings.Repeat("9", 64)
		},
		"unknown_contract": func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) { p.Contract = "future" },
		"wrong_pair": func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) {
			p.SourceHelperSHA256 = strings.Repeat("9", 64)
			e.PolicySHA256 = p.SHA256()
		},
		"wrong_policy": func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) {
			e.PolicySHA256 = strings.Repeat("9", 64)
		},
		"no_change": func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) {
			e.Target = e.Source
			e.TargetNodeGenerationSHA256 = e.SourceNodeGenerationSHA256
		},
		"unknown_version": func(p *CheckpointTransitionPolicy, e *CheckpointTransitionEvidence) { e.Version++ },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			p, e := transitionFixture()
			change(&p, &e)
			if ValidateCheckpointTransitionDiff(p, e) == nil {
				t.Fatal("incomplete or foreign evidence accepted")
			}
		})
	}
	p, _ := transitionFixture()
	if p.ValidAt(p.NotBefore.Add(-time.Nanosecond)) || !p.ValidAt(p.NotBefore) || p.ValidAt(p.ExpiresAt) {
		t.Fatal("policy time boundary")
	}
}
