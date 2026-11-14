// Package resourcepolicy validates explicit host-memory accounting. Validation
// is not evidence of OS enforcement, available memory, or node readiness.
package resourcepolicy

import (
	"errors"
	"math"
)

var ErrInvalid = errors.New("invalid explicit memory resource policy")

// Policy is optional at its owning configuration boundary. A nil policy is a
// legacy configuration, not permission to run work requiring qualified limits.
// Byte quantities are not MiB and must never be deducted per guest.
type Policy struct {
	Version int            `json:"version"`
	Node    NodeProcess    `json:"node"`
	Host    HostAllocation `json:"host"`
}
type NodeProcess struct {
	MemoryMaxBytes uint64 `json:"memory_max_bytes"`
	SwapMaxBytes   uint64 `json:"swap_max_bytes"`
	TransferSlots  uint32 `json:"transfer_slots"`
}
type HostAllocation struct {
	SystemReserveBytes uint64 `json:"system_reserve_bytes"`
	HelperReserveBytes uint64 `json:"helper_reserve_bytes"`
	NodeReserveBytes   uint64 `json:"node_reserve_bytes"`
	RuntimeBudgetBytes uint64 `json:"runtime_budget_bytes"`
}

// ValidateStructure checks the explicitly supplied policy without claiming that
// a host can honor it. No zero field receives an implicit production default.
func (p Policy) ValidateStructure() error {
	for _, n := range []uint64{p.Node.MemoryMaxBytes, p.Host.SystemReserveBytes, p.Host.HelperReserveBytes, p.Host.NodeReserveBytes, p.Host.RuntimeBudgetBytes} {
		if n > math.MaxInt64 {
			return ErrInvalid
		}
	}
	if p.Version != 1 || p.Node.MemoryMaxBytes == 0 || p.Node.SwapMaxBytes != 0 || p.Node.TransferSlots != 1 || p.Host.SystemReserveBytes == 0 || p.Host.HelperReserveBytes == 0 || p.Host.NodeReserveBytes < p.Node.MemoryMaxBytes || p.Host.RuntimeBudgetBytes == 0 {
		return ErrInvalid
	}
	return nil
}

// Validate compares the policy with a separately trusted usable host total and
// independently configured runtime and qualification capacities, all in bytes.
// RuntimeBudgetBytes covers runtime PLUS qualification, not each independently.
// The caller must establish the provenance/freshness of these quantities and
// separately verify OS enforcement. The node reserve is charged once per host.
func (p Policy) Validate(trustedTotalBytes, runtimeCapacityBytes, qualificationCapacityBytes uint64) error {
	if e := p.ValidateStructure(); e != nil {
		return e
	}
	if trustedTotalBytes == 0 || trustedTotalBytes > math.MaxInt64 {
		return ErrInvalid
	}
	remaining := trustedTotalBytes
	for _, n := range []uint64{p.Host.SystemReserveBytes, p.Host.HelperReserveBytes, p.Host.NodeReserveBytes, p.Host.RuntimeBudgetBytes} {
		if n > remaining {
			return ErrInvalid
		}
		remaining -= n
	}
	if runtimeCapacityBytes > p.Host.RuntimeBudgetBytes || qualificationCapacityBytes > p.Host.RuntimeBudgetBytes-runtimeCapacityBytes {
		return ErrInvalid
	}
	return nil
}
