package checkpointpublication

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

// KVMObservation is a typed, offline x86 observation for §3.1 of the durable
// suspend design. Counts and inventories must come from enumeration before
// reading values. They detect partial reads, but cannot prove that the caller
// enumerated a real host. No device, sysfs or procfs access occurs here.
type KVMObservation struct {
	CPUIDCount     int
	CPUID          []KVMCPUID
	MSRCount       int
	MSRIndices     []uint32
	FeatureIndices []uint32
	FeatureMSRs    []KVMFeatureMSR
	ParameterNames []string // module.name, including excluded tunables
	Parameters     []KVMParameter
	TSCKHz         uint32
	TSCScaling     *bool // nil means unobserved, distinct from unsupported
	Clocksource    string
	ProcessorIDs   []uint32 // may be sparse
	Processors     []KVMProcessor
}

type KVMCPUID struct {
	Function uint32 `json:"function"`
	Index    uint32 `json:"index"`
	Flags    uint32 `json:"flags"`
	EAX      uint32 `json:"eax"`
	EBX      uint32 `json:"ebx"`
	ECX      uint32 `json:"ecx"`
	EDX      uint32 `json:"edx"`
}

type KVMFeatureMSR struct {
	Index uint32 `json:"index"`
	Value uint64 `json:"value"`
}

type KVMParameter struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type KVMProcessor struct {
	ID           uint32   `json:"id"`
	PhysicalBits uint8    `json:"physical_bits"`
	VirtualBits  uint8    `json:"virtual_bits"`
	Bugs         []string `json:"bugs"` // nil means missing, [] means observed empty
}

// KVMPlatform preserves separate component digests for comparing two
// observations. A matching digest does not establish restore eligibility.
type KVMPlatform struct {
	SupportedCPUIDSHA256 string         `json:"kvm_supported_cpuid_sha256"`
	MSRsSHA256           string         `json:"kvm_msrs_sha256"`
	ParamsSHA256         string         `json:"kvm_params_sha256"`
	TSCKHz               uint32         `json:"tsc_khz"`
	TSCScaling           bool           `json:"tsc_scaling"`
	Clocksource          string         `json:"clocksource"`
	Processors           []KVMProcessor `json:"processors"`
}

var (
	ErrKVMObservation = errors.New("incomplete or invalid KVM platform observation")
	platformParamName = regexp.MustCompile(`^(kvm|kvm_intel|kvm_amd)\.[A-Za-z0-9_]{1,128}$`)
	platformToken     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	platformValue     = regexp.MustCompile(`^[!-~][ -~]*$`)
)

func excludedKVMParameter(name string) bool {
	switch name {
	case "kvm.halt_poll_ns", "kvm.halt_poll_ns_grow", "kvm.halt_poll_ns_grow_start", "kvm.halt_poll_ns_shrink",
		"kvm.nx_huge_pages_recovery_ratio", "kvm.nx_huge_pages_recovery_period_ms":
		return true
	}
	return false
}

func platformHash(domain string, v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte(domain+"\x00"), raw...))
	return hex.EncodeToString(sum[:])
}

// sortedInventory matches one value per enumerated identity, independent of
// collection order. Sort copies so caller-owned observations remain unchanged.
func sortedInventory[T any, K cmp.Ordered](ids []K, values []T, key func(T) K) ([]T, bool) {
	if len(ids) == 0 || len(ids) != len(values) {
		return nil, false
	}
	ids, values = slices.Clone(ids), slices.Clone(values)
	slices.Sort(ids)
	slices.SortFunc(values, func(a, b T) int { return cmp.Compare(key(a), key(b)) })
	for i, id := range ids {
		if id != key(values[i]) || (i > 0 && ids[i-1] == id) {
			return nil, false
		}
	}
	return values, true
}

// Platform validates one complete observation before hashing. V1 refuses
// ambiguous repeated CPUID function/index pairs and mixed vendor modules.
func (o KVMObservation) Platform() (KVMPlatform, error) {
	if o.CPUIDCount < 1 || o.CPUIDCount > 4096 || o.CPUIDCount != len(o.CPUID) ||
		o.MSRCount < 1 || o.MSRCount > 65536 || o.MSRCount != len(o.MSRIndices) ||
		len(o.FeatureIndices) > 65536 || len(o.ParameterNames) > 4096 || len(o.ProcessorIDs) > 4096 ||
		o.TSCKHz == 0 || o.TSCScaling == nil || !platformToken.MatchString(o.Clocksource) {
		return KVMPlatform{}, ErrKVMObservation
	}
	cpuid := slices.Clone(o.CPUID)
	slices.SortFunc(cpuid, func(a, b KVMCPUID) int {
		return cmp.Or(cmp.Compare(a.Function, b.Function), cmp.Compare(a.Index, b.Index))
	})
	for i := 1; i < len(cpuid); i++ {
		if cpuid[i].Function == cpuid[i-1].Function && cpuid[i].Index == cpuid[i-1].Index {
			return KVMPlatform{}, ErrKVMObservation
		}
	}
	msrs := slices.Clone(o.MSRIndices)
	slices.Sort(msrs)
	if len(slices.Compact(msrs)) != len(msrs) {
		return KVMPlatform{}, ErrKVMObservation
	}
	features, ok := sortedInventory(o.FeatureIndices, o.FeatureMSRs, func(m KVMFeatureMSR) uint32 { return m.Index })
	if !ok {
		return KVMPlatform{}, ErrKVMObservation
	}
	params, ok := sortedInventory(o.ParameterNames, o.Parameters, func(p KVMParameter) string { return p.Name })
	if !ok {
		return KVMPlatform{}, ErrKVMObservation
	}
	var core, amd, intel bool
	for _, p := range params {
		if !platformParamName.MatchString(p.Name) || len(p.Value) > 4096 || !platformValue.MatchString(p.Value) || strings.HasSuffix(p.Value, " ") {
			return KVMPlatform{}, ErrKVMObservation
		}
		if excludedKVMParameter(p.Name) {
			continue
		}
		switch module, _, _ := strings.Cut(p.Name, "."); module {
		case "kvm":
			core = true
		case "kvm_amd":
			amd = true
		case "kvm_intel":
			intel = true
		}
	}
	if !core || amd == intel {
		return KVMPlatform{}, ErrKVMObservation
	}
	params = slices.DeleteFunc(params, func(p KVMParameter) bool { return excludedKVMParameter(p.Name) })
	cpus, ok := sortedInventory(o.ProcessorIDs, o.Processors, func(p KVMProcessor) uint32 { return p.ID })
	if !ok {
		return KVMPlatform{}, ErrKVMObservation
	}
	for i, cpu := range cpus {
		if cpu.PhysicalBits == 0 || cpu.PhysicalBits > 64 || cpu.VirtualBits == 0 || cpu.VirtualBits > 64 || cpu.Bugs == nil || len(cpu.Bugs) > 256 {
			return KVMPlatform{}, ErrKVMObservation
		}
		bugs := slices.Clone(cpu.Bugs)
		slices.Sort(bugs)
		for j, bug := range bugs {
			if !platformToken.MatchString(bug) || (j > 0 && bug == bugs[j-1]) {
				return KVMPlatform{}, ErrKVMObservation
			}
		}
		cpus[i].Bugs = bugs
	}
	return KVMPlatform{
		SupportedCPUIDSHA256: platformHash("checkpoint-kvm-cpuid-v1", cpuid),
		// Each sorted feature entry includes its enumerated index and observed value.
		MSRsSHA256: platformHash("checkpoint-kvm-msrs-v1", struct {
			Indices  []uint32        `json:"indices"`
			Features []KVMFeatureMSR `json:"features"`
		}{msrs, features}),
		ParamsSHA256: platformHash("checkpoint-kvm-params-v1", params),
		TSCKHz:       o.TSCKHz, TSCScaling: *o.TSCScaling, Clocksource: o.Clocksource, Processors: cpus,
	}, nil
}

// SHA256 returns the class input for an independently observed platform.
func (o KVMObservation) SHA256() (string, error) {
	p, err := o.Platform()
	if err != nil {
		return "", err
	}
	return platformHash("checkpoint-kvm-platform-v1", p), nil
}
