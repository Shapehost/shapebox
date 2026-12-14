package resourcepolicy

import (
	"encoding/json"
	"errors"
	"math"
	"testing"
)

func fixture() Policy {
	return Policy{Version: 1, Node: NodeProcess{MemoryMaxBytes: 10, TransferSlots: 1}, Host: HostAllocation{SystemReserveBytes: 20, HelperReserveBytes: 15, NodeReserveBytes: 10, RuntimeBudgetBytes: 55}}
}
func TestExplicitPolicyExactHostAndCombinedRuntimeBoundary(t *testing.T) {
	p := fixture()
	if e := p.Validate(100, 40, 15); e != nil {
		t.Fatal(e)
	}
	if e := p.Validate(99, 40, 15); !errors.Is(e, ErrInvalid) {
		t.Fatal("host overcommit", e)
	}
	if e := p.Validate(100, 40, 16); !errors.Is(e, ErrInvalid) {
		t.Fatal("qualification not included", e)
	}
	if e := p.Validate(100, 56, 0); !errors.Is(e, ErrInvalid) {
		t.Fatal("runtime over budget", e)
	}
	if e := p.Validate(100, 0, 0); e != nil {
		t.Fatal("empty runtime configuration", e)
	}
	p.Host.NodeReserveBytes = 11
	if e := p.Validate(101, 40, 15); e != nil {
		t.Fatal("explicit larger host reserve", e)
	}
}
func TestExplicitPolicyRejectsMissingOrUnsupportedFields(t *testing.T) {
	for name, change := range map[string]func(*Policy){"version": func(p *Policy) { p.Version = 2 }, "memory": func(p *Policy) { p.Node.MemoryMaxBytes = 0 }, "swap": func(p *Policy) { p.Node.SwapMaxBytes = 1 }, "slots-zero": func(p *Policy) { p.Node.TransferSlots = 0 }, "slots-two": func(p *Policy) { p.Node.TransferSlots = 2 }, "system": func(p *Policy) { p.Host.SystemReserveBytes = 0 }, "helper": func(p *Policy) { p.Host.HelperReserveBytes = 0 }, "node-small": func(p *Policy) { p.Host.NodeReserveBytes = 9 }, "runtime": func(p *Policy) { p.Host.RuntimeBudgetBytes = 0 }} {
		t.Run(name, func(t *testing.T) {
			p := fixture()
			change(&p)
			if !errors.Is(p.ValidateStructure(), ErrInvalid) || !errors.Is(p.Validate(100, 40, 15), ErrInvalid) {
				t.Fatal("invalid policy accepted")
			}
		})
	}
	if e := (Policy{}).Validate(100, 0, 0); !errors.Is(e, ErrInvalid) {
		t.Fatal("zero defaults", e)
	}
	if e := fixture().Validate(0, 0, 0); !errors.Is(e, ErrInvalid) {
		t.Fatal("missing trusted total", e)
	}
}
func TestExplicitPolicyOverflowCannotCreateCapacity(t *testing.T) {
	p := fixture()
	p.Host.RuntimeBudgetBytes = math.MaxUint64
	if e := p.Validate(math.MaxUint64, 1, 1); !errors.Is(e, ErrInvalid) {
		t.Fatal("host sum wrapped", e)
	}
	p = fixture()
	if e := p.Validate(100, math.MaxUint64, 2); !errors.Is(e, ErrInvalid) {
		t.Fatal("runtime sum wrapped", e)
	}
	if e := p.Validate(100, 1, math.MaxUint64); !errors.Is(e, ErrInvalid) {
		t.Fatal("qualification sum wrapped", e)
	}
	p.Host.RuntimeBudgetBytes = math.MaxInt64 - 45
	if e := p.Validate(math.MaxInt64, p.Host.RuntimeBudgetBytes-1, 1); e != nil {
		t.Fatal("representable boundary rejected", e)
	}
}
func TestExplicitPolicyJSONUsesBytesAndPreservesValues(t *testing.T) {
	p := fixture()
	b, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	const want = `{"version":1,"node":{"memory_max_bytes":10,"swap_max_bytes":0,"transfer_slots":1},"host":{"system_reserve_bytes":20,"helper_reserve_bytes":15,"node_reserve_bytes":10,"runtime_budget_bytes":55}}`
	if string(b) != want {
		t.Fatal(string(b))
	}
	var q Policy
	if e = json.Unmarshal(b, &q); e != nil || q != p {
		t.Fatal("roundtrip", e)
	}
}

func TestExplicitPolicyRejectsUnsignedValuesOutsideOSLimits(t *testing.T) {
	p := fixture()
	p.Node.MemoryMaxBytes = uint64(math.MaxInt64) + 1
	p.Host.NodeReserveBytes = p.Node.MemoryMaxBytes
	if !errors.Is(p.ValidateStructure(), ErrInvalid) {
		t.Fatal("unsigned OS limit accepted")
	}
	p = fixture()
	p.Host.RuntimeBudgetBytes = uint64(math.MaxInt64) + 1
	if !errors.Is(p.ValidateStructure(), ErrInvalid) {
		t.Fatal("unsigned budget accepted")
	}
	if !errors.Is(fixture().Validate(uint64(math.MaxInt64)+1, 1, 1), ErrInvalid) {
		t.Fatal("unsigned host total accepted")
	}
}

// Individually representable OS limits can still wrap a uint64 sum.
// A naive addition would yield a total of 11 bytes in this case.
func TestExplicitPolicyRejectsWrappedHostSumWithValidFields(t *testing.T) {
	p := fixture()
	p.Host.SystemReserveBytes = math.MaxInt64
	p.Host.HelperReserveBytes = math.MaxInt64
	p.Host.RuntimeBudgetBytes = 3
	if err := p.ValidateStructure(); err != nil {
		t.Fatal("expected individually valid fields", err)
	}
	if err := p.Validate(math.MaxInt64, 2, 1); !errors.Is(err, ErrInvalid) {
		t.Fatal("wrapped host reservation accepted", err)
	}
}
