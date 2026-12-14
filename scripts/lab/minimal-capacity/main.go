// Command minimal-capacity checks arithmetic for two offline, empty-baseline
// scenarios. No host paths, live observations or installation actions.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

const mib = 1 << 20

// placement is optional for pre-install estimates. When supplied, both
// limits apply to the entire scenario on one empty node and one empty project.
type placement struct {
	Node    machines.Capacity `json:"node"`
	Project machines.Quota    `json:"project"`
}

type observation struct {
	Scenario                 string                       `json:"scenario"`
	Shape                    runtimeprofile.Shape         `json:"shape"`
	Envelope                 hostruntime.ResourceEnvelope `json:"envelope"`
	VisibleCPUs              int64                        `json:"visible_cpus"`
	MemoryAvailableBytes     int64                        `json:"memory_available_bytes"`
	XFSAvailableBytes        int64                        `json:"xfs_available_bytes"`
	XFSFreeInodes            int64                        `json:"xfs_free_inodes"`
	XFSTotalInodes           int64                        `json:"xfs_total_inodes"`
	OtherGrowthBytes         int64                        `json:"other_growth_bytes"`
	ParentAvailableBytes     int64                        `json:"parent_available_bytes"`
	ParentProjectedFreeBytes int64                        `json:"parent_projected_free_bytes"`
	RootBytes                int64                        `json:"root_bytes"`
	DataBytes                int64                        `json:"data_bytes"`
	FirecrackerBytes         int64                        `json:"firecracker_bytes"`
	JailerBytes              int64                        `json:"jailer_bytes"`
	KernelBytes              int64                        `json:"kernel_bytes"`
	InitrdBytes              int64                        `json:"initrd_bytes"`
	Placement                *placement                   `json:"placement,omitempty"`
}

type tenantCapacity struct {
	VCPUs     int64 `json:"vcpus"`
	MemoryMiB int64 `json:"memory_mib"`
	DiskMiB   int64 `json:"disk_mib"`
}

type estimate struct {
	Scope              string         `json:"scope"`
	Scenario           string         `json:"scenario"`
	ShapeSHA256        string         `json:"shape_sha256"`
	PolicySHA256       string         `json:"policy_sha256"`
	Slots              int64          `json:"project_slots"`
	Tenant             tenantCapacity `json:"minimum_tenant_capacity"`
	RequiredCPUs       int64          `json:"required_visible_cpus"`
	QualificationBytes int64          `json:"qualification_bytes"`
	MemoryMiB          int64          `json:"required_available_memory_mib"`
	LiveFreeMiB        int64          `json:"live_xfs_floor_mib"`
	InstallMiB         int64          `json:"install_xfs_mib_before_other_growth"`
	MarginBytes        int64          `json:"xfs_margin_bytes"`
	PlacementChecked   bool           `json:"placement_limits_checked"`
	Shortfalls         []string       `json:"shortfalls"`
}

// Require explicit counter values, including zero growth. The typed round
// trip rejects omitted fields, aliases, duplicates, unknowns and nulls.
func read(r io.Reader) (observation, error) {
	const limit = 16 << 10
	var o observation
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	var compact bytes.Buffer
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &o) != nil || json.Compact(&compact, raw) != nil {
		return observation{}, errors.New("invalid or oversized observation")
	}
	canonical, err := json.Marshal(o)
	if err != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return observation{}, errors.New("use the exact fields and order of the example")
	}
	return o, nil
}

// These are the ConfigureCapacity and ConfigureQuota dimension bounds.
// The helper envelope and workload minima are separate fit checks.
func validLimits(cpu, memory, disk int64) bool {
	return cpu > 0 && cpu <= 1_000_000 && memory > 0 && memory <= 1<<40 && disk > 0 && disk <= 1<<40
}

func calculate(o observation) (estimate, error) {
	e, s := o.Envelope, o.Shape
	// G3 identity and budget only. Neither the desktop nor LW8 smoke
	// shape can silently stand in for the minimal candidate.
	shape := runtimeprofile.Shape{Version: 1, VCPUs: 1, MemoryMiB: 512, OverheadMiB: 512, DiskMiB: 3072, SnapshotMiB: 512, PidsMax: 64}
	policy := resourcepolicy.Policy{Version: 1,
		Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 256 * mib, TransferSlots: 1},
		Host: resourcepolicy.HostAllocation{SystemReserveBytes: 2048 * mib, HelperReserveBytes: 256 * mib, NodeReserveBytes: 256 * mib, RuntimeBudgetBytes: 6144 * mib}}
	if s != shape || !s.Valid() || e.Policy != policy || !e.Valid() {
		return estimate{}, errors.New("unexpected minimal profile, policy or invalid resource envelope")
	}
	reserve := hostruntime.QualificationReserve{VCPUs: s.VCPUs, MemoryMiB: s.MemoryBudgetMiB(), DiskMiB: s.DiskBudgetMiB()}
	if e.QualificationReserve == nil || *e.QualificationReserve != reserve {
		return estimate{}, errors.New("qualification must reserve one exact shape")
	}
	if o.RootBytes != 2<<30 || o.DataBytes != 1<<30 || o.RootBytes+o.DataBytes > s.DiskMiB*mib {
		return estimate{}, errors.New("minimal disk pair differs")
	}
	// RunQualification with this explicit profile and envelope also
	// calls checkpointBinaryVersion for both executable artifacts.
	if o.FirecrackerBytes > 128*mib || o.JailerBytes > 128*mib {
		return estimate{}, errors.New("qualification version probe requires binaries of at most 128 MiB")
	}
	// qualificationArtifactsFit counts Firecracker twice and adds the
	// 160 MiB metadata and 17 MiB provenance budgets.
	artifacts := o.RootBytes + o.DataBytes + 177*mib
	for _, size := range []int64{o.FirecrackerBytes, o.FirecrackerBytes, o.JailerBytes, o.KernelBytes, o.InitrdBytes} {
		if size <= 0 || size > 512*mib {
			return estimate{}, errors.New("missing or oversized artifact")
		}
		artifacts += size
	}
	if o.VisibleCPUs <= 0 || o.VisibleCPUs > 4 || e.HostTotalBytes > 16<<30 ||
		e.HostTotalBytes%1024 != 0 || o.MemoryAvailableBytes%1024 != 0 ||
		o.MemoryAvailableBytes < 0 || uint64(o.MemoryAvailableBytes) > e.HostTotalBytes ||
		o.XFSAvailableBytes < 0 || o.XFSAvailableBytes > 96<<30 || o.OtherGrowthBytes < 0 || o.OtherGrowthBytes > 96<<30 ||
		o.XFSFreeInodes < 0 || o.XFSFreeInodes > o.XFSTotalInodes || o.XFSTotalInodes <= 0 ||
		o.ParentAvailableBytes < 0 || o.ParentProjectedFreeBytes > o.ParentAvailableBytes {
		return estimate{}, errors.New("inconsistent observation counters")
	}

	var active, slots, checkpoints int64
	switch o.Scenario {
	case "single-create":
		active, slots = 1, 1
	case "bounded-peak":
		active, slots, checkpoints = 2, 4, 1
	default:
		return estimate{}, errors.New("unknown scenario")
	}
	copyMiB := s.MemoryMiB + s.DiskMiB + 64
	tenant := tenantCapacity{VCPUs: active * s.VCPUs, MemoryMiB: active * s.MemoryBudgetMiB(),
		DiskMiB: slots*s.DiskBudgetMiB() + checkpoints*3*copyMiB}
	// Size to the proposed fleet ceiling, even when the workload is
	// smaller. Already pinned images occupy space before the observation.
	charged := e.Fleet.DiskMiB + reserve.DiskMiB
	out := estimate{Scope: "offline_sizing_only", Scenario: o.Scenario, ShapeSHA256: s.SHA256(), PolicySHA256: e.PolicySHA256(), Slots: slots, Tenant: tenant,
		RequiredCPUs: e.Fleet.VCPUs + reserve.VCPUs, QualificationBytes: artifacts,
		MemoryMiB: e.Fleet.MemoryMiB + reserve.MemoryMiB + 256, LiveFreeMiB: charged + 768,
		InstallMiB: 2*charged + 768 + 1024 + 16384, Shortfalls: []string{}}
	out.MarginBytes = o.XFSAvailableBytes - o.OtherGrowthBytes - out.InstallMiB*mib
	check := func(ok bool, reason string) {
		if !ok {
			out.Shortfalls = append(out.Shortfalls, reason)
		}
	}
	check(e.AllowsCapacity(tenant.VCPUs, tenant.MemoryMiB, tenant.DiskMiB), "tenant capacity")
	if o.Placement != nil {
		node, q := o.Placement.Node, o.Placement.Project
		if !validLimits(node.VCPUs, node.MemoryMiB, node.DiskMiB) || !validLimits(q.VCPUs, q.MemoryMiB, q.DiskMiB) ||
			q.Machines < 1 || q.Machines > 1_000_000 || len(q.Pool) == 0 || len(q.Pool) > 128 || strings.ContainsRune(q.Pool, 0) {
			return estimate{}, errors.New("invalid placement limits")
		}
		if pin := node.ResourcePolicySHA256; pin != nil {
			if len(*pin) != 64 || strings.Trim(*pin, "0123456789abcdef") != "" {
				return estimate{}, errors.New("invalid node policy pin")
			}
			check(*pin == out.PolicySHA256, "node policy pin")
		}
		out.PlacementChecked = true
		check(!node.Maintenance, "node maintenance")
		check(e.AllowsCapacity(node.VCPUs, node.MemoryMiB, node.DiskMiB), "node exceeds helper fleet")
		check(node.VCPUs >= tenant.VCPUs && node.MemoryMiB >= tenant.MemoryMiB && node.DiskMiB >= tenant.DiskMiB, "node capacity")
		check(q.Pool == "lab", "project pool")
		check(q.Machines >= slots, "project slots")
		check(q.VCPUs >= tenant.VCPUs && q.MemoryMiB >= tenant.MemoryMiB && q.DiskMiB >= tenant.DiskMiB, "project quota")
	}
	check(o.VisibleCPUs >= out.RequiredCPUs, "visible CPUs")
	check(o.MemoryAvailableBytes >= out.MemoryMiB*mib, "available memory")
	check(artifacts <= reserve.DiskMiB*mib, "qualification artifacts")
	check(out.MarginBytes >= 0, "direct XFS space")
	// With initrd, a fresh boot requires 11 inodes and restore two more.
	// This is an operation floor, not the total number a run consumes.
	check(o.XFSFreeInodes >= 11+2*checkpoints, "XFS operation inode floor")
	check(o.ParentAvailableBytes >= 100<<30, "parent available space")
	check(o.ParentProjectedFreeBytes >= 30<<30, "parent projected space")
	return out, nil
}

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "expected one offline observation on stdin")
		os.Exit(2)
	}
	o, err := read(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	result, err := calculate(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(2)
	}
	if len(result.Shortfalls) > 0 {
		os.Exit(1)
	}
}
