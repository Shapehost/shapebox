package checkpointpublication

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func platformFixture() KVMObservation {
	scaling := false
	return KVMObservation{
		CPUIDCount: 3, CPUID: []KVMCPUID{
			{Function: 7, Index: 1, Flags: 1, EAX: 2, EBX: 3, ECX: 4, EDX: 5},
			{Function: 0, EAX: 7}, {Function: 7, Index: 0, Flags: 1},
		},
		MSRCount: 2, MSRIndices: []uint32{0x174, 0x10},
		FeatureIndices: []uint32{0x10a, 0x10b}, FeatureMSRs: []KVMFeatureMSR{{0x10b, 0}, {0x10a, 1 << 62}},
		ParameterNames: []string{"kvm_amd.nested", "kvm.ignore_msrs", "kvm.enable_pmu"},
		Parameters:     []KVMParameter{{"kvm.ignore_msrs", "N"}, {"kvm.enable_pmu", "Y"}, {"kvm_amd.nested", "1"}},
		TSCKHz:         3200000, TSCScaling: &scaling, Clocksource: "tsc",
		ProcessorIDs: []uint32{0, 3}, Processors: []KVMProcessor{
			{3, 48, 57, []string{"spectre_v2", "spectre_v1"}}, {0, 48, 57, []string{}},
		},
	}
}

func TestKVMPlatformCanonical(t *testing.T) {
	o := platformFixture()
	digest, err := o.SHA256()
	if err != nil || digest != "4dbb107693df716e53b6d3468c95ee4cd814769c29bd112c7f3fd54766cab878" {
		t.Errorf("v1 platform digest %q: %v", digest, err)
	}
	if !reflect.DeepEqual(o, platformFixture()) {
		t.Fatal("modified input during normalization")
	}
	slices.Reverse(o.CPUID)
	slices.Reverse(o.MSRIndices)
	slices.Reverse(o.FeatureIndices)
	slices.Reverse(o.FeatureMSRs)
	slices.Reverse(o.ParameterNames)
	slices.Reverse(o.Parameters)
	slices.Reverse(o.ProcessorIDs)
	slices.Reverse(o.Processors[0].Bugs)
	slices.Reverse(o.Processors)
	if got, err := o.SHA256(); err != nil || got != digest {
		t.Fatal("enumeration order changed the digest", err)
	}
	p, err := o.Platform()
	if err != nil || p.Processors[0].Bugs == nil || p.TSCScaling {
		t.Fatal("observed empty bugs or unsupported scaling lost", err)
	}
	raw, err := json.Marshal(p)
	if err != nil || classFixtureHash("checkpoint-kvm-platform-v1\x00"+string(raw)) != digest {
		t.Fatal("component encoding or domain changed", err)
	}
	o.Processors[1].Bugs[0] = "changed"
	if p.Processors[1].Bugs[0] == "changed" {
		t.Fatal("component aliases source observations")
	}
}

func TestKVMPlatformChangesClass(t *testing.T) {
	base, err := platformFixture().SHA256()
	if err != nil {
		t.Fatal(err)
	}
	m := classFixtureManifest()
	before, err := ClassFor(m, base)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*KVMObservation){
		"function":         func(o *KVMObservation) { o.CPUID[0].Function++ },
		"index":            func(o *KVMObservation) { o.CPUID[0].Index++ },
		"flags":            func(o *KVMObservation) { o.CPUID[0].Flags++ },
		"eax":              func(o *KVMObservation) { o.CPUID[0].EAX++ },
		"ebx":              func(o *KVMObservation) { o.CPUID[0].EBX++ },
		"ecx":              func(o *KVMObservation) { o.CPUID[0].ECX++ },
		"edx":              func(o *KVMObservation) { o.CPUID[0].EDX++ },
		"msr":              func(o *KVMObservation) { o.MSRIndices[0]++ },
		"feature id":       func(o *KVMObservation) { o.FeatureIndices[1]++; o.FeatureMSRs[0].Index++ },
		"feature low bit":  func(o *KVMObservation) { o.FeatureMSRs[1].Value++ },
		"feature high bit": func(o *KVMObservation) { o.FeatureMSRs[0].Value = 1 << 63 },
		"parameter":        func(o *KVMObservation) { o.Parameters[0].Value = "Y" },
		"vendor": func(o *KVMObservation) {
			o.Parameters[2].Name = "kvm_intel.nested"
			o.ParameterNames[0] = o.Parameters[2].Name
		},
		"tsc frequency":         func(o *KVMObservation) { o.TSCKHz++ },
		"tsc scaling":           func(o *KVMObservation) { *o.TSCScaling = true },
		"clock source":          func(o *KVMObservation) { o.Clocksource = "kvm-clock" },
		"physical address size": func(o *KVMObservation) { o.Processors[0].PhysicalBits-- },
		"virtual address size":  func(o *KVMObservation) { o.Processors[1].VirtualBits-- },
		"bugs per cpu": func(o *KVMObservation) {
			o.Processors[0].Bugs, o.Processors[1].Bugs = o.Processors[1].Bugs, o.Processors[0].Bugs
		},
	} {
		t.Run(name, func(t *testing.T) {
			o := platformFixture()
			edit(&o)
			got, err := o.SHA256()
			if err != nil || got == base {
				t.Fatal("platform change missed", err)
			}
			after, err := ClassFor(m, got)
			if err != nil || before.SHA256() == after.SHA256() {
				t.Fatal("class change missed", err)
			}
		})
	}
}

func TestKVMPlatformClosedExclusions(t *testing.T) {
	base, err := platformFixture().SHA256()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"halt_poll_ns", "halt_poll_ns_grow", "halt_poll_ns_grow_start", "halt_poll_ns_shrink", "nx_huge_pages_recovery_ratio", "nx_huge_pages_recovery_period_ms"} {
		for _, prefix := range []string{"kvm.", "kvm_amd.", "kvm.other_"} {
			o := platformFixture()
			o.ParameterNames = append(o.ParameterNames, prefix+name)
			o.Parameters = append(o.Parameters, KVMParameter{prefix + name, "1"})
			got, err := o.SHA256()
			o.Parameters[len(o.Parameters)-1].Value = "2"
			updated, updateErr := o.SHA256()
			if err != nil || updateErr != nil || (got == base) != (prefix == "kvm.") || (updated == got) != (prefix == "kvm.") {
				t.Errorf("unexpected exclusion for %s%s", prefix, name)
			}
		}
	}
}

func TestKVMPlatformRejectsPartialObservation(t *testing.T) {
	for name, edit := range map[string]func(*KVMObservation){
		"short cpuid":             func(o *KVMObservation) { o.CPUID = o.CPUID[:2] },
		"duplicate cpuid":         func(o *KVMObservation) { o.CPUID[0] = o.CPUID[2] },
		"short msr":               func(o *KVMObservation) { o.MSRIndices = o.MSRIndices[:1] },
		"duplicate msr":           func(o *KVMObservation) { o.MSRIndices[1] = o.MSRIndices[0] },
		"feature value missing":   func(o *KVMObservation) { o.FeatureMSRs = o.FeatureMSRs[1:] },
		"unlisted feature":        func(o *KVMObservation) { o.FeatureMSRs[0].Index++ },
		"duplicate feature":       func(o *KVMObservation) { o.FeatureIndices[0]++; o.FeatureMSRs[1].Index++ },
		"parameter missing":       func(o *KVMObservation) { o.Parameters = o.Parameters[1:] },
		"parameter value missing": func(o *KVMObservation) { o.Parameters[0].Value = "" },
		"parameter control":       func(o *KVMObservation) { o.Parameters[0].Value = "a\x00b" },
		"oversize value":          func(o *KVMObservation) { o.Parameters[0].Value = strings.Repeat("x", 4097) },
		"unlisted parameter":      func(o *KVMObservation) { o.Parameters[0].Name = "kvm.other" },
		"no vendor":               func(o *KVMObservation) { o.Parameters = o.Parameters[:2]; o.ParameterNames = o.ParameterNames[1:] },
		"mixed vendors": func(o *KVMObservation) {
			o.Parameters[0].Name = "kvm_intel.nested"
			o.ParameterNames[1] = o.Parameters[0].Name
		},
		"frequency":          func(o *KVMObservation) { o.TSCKHz = 0 },
		"scaling":            func(o *KVMObservation) { o.TSCScaling = nil },
		"clock":              func(o *KVMObservation) { o.Clocksource = "" },
		"missing processor":  func(o *KVMObservation) { o.Processors = o.Processors[1:] },
		"unlisted processor": func(o *KVMObservation) { o.Processors[0].ID++ },
		"physical size":      func(o *KVMObservation) { o.Processors[0].PhysicalBits = 0 },
		"virtual size":       func(o *KVMObservation) { o.Processors[0].VirtualBits = 65 },
		"missing bugs":       func(o *KVMObservation) { o.Processors[1].Bugs = nil },
		"duplicate bugs":     func(o *KVMObservation) { o.Processors[0].Bugs[1] = "spectre_v2" },
	} {
		t.Run(name, func(t *testing.T) {
			o := platformFixture()
			edit(&o)
			if got, err := o.SHA256(); !errors.Is(err, ErrKVMObservation) || got != "" {
				t.Fatal("partial observation yielded a digest", err)
			}
		})
	}
}
