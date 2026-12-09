package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"math"
	"strconv"
)

type ResourceEnvelope struct {
	Version              int                   `json:"version"`
	Policy               resourcepolicy.Policy `json:"policy"`
	HostTotalBytes       uint64                `json:"host_total_bytes"`
	Fleet                FleetLimits           `json:"fleet"`
	QualificationReserve *QualificationReserve `json:"qualification_reserve,omitempty"`
	NodeExecutableSHA256 string                `json:"node_executable_sha256"`
	Cgroups              []ResourceCgroup      `json:"cgroups"`
}
type ResourceCgroup struct {
	Path          string `json:"path"`
	MemoryMax     string `json:"memory_max"`
	MemorySwapMax string `json:"memory_swap_max"`
}

const resourceNodeCgroup = "/system.slice/agents-cloud-node.service"

var resourceCgroupPaths = []string{"/", "/system.slice", delegatedCgroupRelative, delegatedCgroupRelative + "/persistent", delegatedCgroupRelative + "/smoke", delegatedCgroupRelative + "/supervisor", resourceNodeCgroup}

func resourceLimit(s string) (uint64, bool) {
	if s == "max" {
		return math.MaxUint64, true
	}
	n, e := strconv.ParseUint(s, 10, 63)
	return n, e == nil && strconv.FormatUint(n, 10) == s
}
func (r ResourceEnvelope) Valid() bool {
	if r.Version != 1 || !r.Fleet.Valid() || !digestPattern.MatchString(r.NodeExecutableSHA256) || len(r.Cgroups) != len(resourceCgroupPaths) {
		return false
	}
	var qualification uint64
	if r.QualificationReserve != nil {
		if !r.QualificationReserve.Valid() {
			return false
		}
		qualification = uint64(r.QualificationReserve.MemoryMiB) << 20
	}
	tenant := uint64(r.Fleet.MemoryMiB) << 20
	if r.Policy.Validate(r.HostTotalBytes, tenant, qualification) != nil {
		return false
	}
	h := r.Policy.Host
	total := h.SystemReserveBytes + h.HelperReserveBytes + h.NodeReserveBytes + h.RuntimeBudgetBytes
	needs := []uint64{total, total, h.HelperReserveBytes + h.RuntimeBudgetBytes, tenant, qualification, h.HelperReserveBytes, r.Policy.Node.MemoryMaxBytes}
	for i, c := range r.Cgroups {
		limit, ok := resourceLimit(c.MemoryMax)
		if !ok || c.Path != resourceCgroupPaths[i] || limit < needs[i] {
			return false
		}
		if _, ok = resourceLimit(c.MemorySwapMax); !ok {
			return false
		}
		if i == 0 && (c.MemoryMax != "max" || c.MemorySwapMax != "max") {
			return false
		}
		if c.Path == resourceNodeCgroup && (c.MemoryMax != strconv.FormatUint(r.Policy.Node.MemoryMaxBytes, 10) || c.MemorySwapMax != "0") {
			return false
		}
	}
	return true
}
func (r ResourceEnvelope) PolicySHA256() string {
	b, _ := json.Marshal(r.Policy)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func (r ResourceEnvelope) AllowsCapacity(vcpus, memoryMiB, diskMiB int64) bool {
	return r.Valid() && vcpus > 0 && memoryMiB > 0 && diskMiB > 0 && vcpus <= r.Fleet.VCPUs && memoryMiB <= r.Fleet.MemoryMiB && diskMiB <= r.Fleet.DiskMiB
}

type resourceEnvelopeKey struct{}
type resourceEnvelopeConfig struct {
	policy        resourcepolicy.Policy
	fleet         FleetLimits
	qualification *QualificationReserve
}

// WithResourceEnvelope is used only by the trusted initialized helper. It adds
// fresh observation requirements, never cached capacity or request-supplied data.
func WithResourceEnvelope(ctx context.Context, policy resourcepolicy.Policy, fleet FleetLimits, qualification *QualificationReserve) context.Context {
	var q *QualificationReserve
	if qualification != nil {
		copy := *qualification
		q = &copy
	}
	return context.WithValue(ctx, resourceEnvelopeKey{}, resourceEnvelopeConfig{policy, fleet, q})
}
