package hostruntime

import (
	"errors"
	"math"
	"math/bits"
	"strings"
)

// ancestorMemory is the effective memory.max of every cgroup that encloses
// the persistent fleet (INS-04). math.MaxUint64 means "max" (unlimited).
// Root has no memory controller files and host MemTotal is covered by the
// resource envelope and fleetHostResourceCapacity, so neither is listed.
type ancestorMemory struct {
	Persistent, Helper, System uint64
}

// ancestorReservation is memory the helper must leave free in an ancestor
// for things it does not admit: the helper supervisor (HelperBytes, under
// agents-cloud-helper.service) and the node process (NodeBytes, a sibling
// under system.slice). Legacy installations without a resource policy have
// no reservation; their admitted fleet must still fit every ancestor limit.
type ancestorReservation struct {
	HelperBytes, NodeBytes uint64
}

// ErrAncestorCapacity is returned (wrapped with ErrBusy) when admitting
// would let the sum of per-runtime memory.max exceed an ancestor limit read
// from the host, so the kernel could OOM-kill a co-tenant to satisfy it.
var ErrAncestorCapacity = errors.New("admitted memory exceeds an ancestor cgroup limit")

// admits reports whether admittedMiB of runtime memory (the sum of every
// active runtime's memory.max, plus any qualification reserve) fits:
//
//   - persistent       >= admitted
//   - helper service   >= helper reservation + admitted
//   - system.slice     >= helper + node reservation + admitted
//
// Any overflow, negative input or unknown limit refuses.
func (a ancestorMemory) admits(admittedMiB int64, r ancestorReservation) bool {
	if admittedMiB < 0 || admittedMiB > math.MaxInt64>>20 {
		return false
	}
	admitted := uint64(admittedMiB) << 20
	helper, c1 := bits.Add64(admitted, r.HelperBytes, 0)
	system, c2 := bits.Add64(helper, r.NodeBytes, 0)
	if c1 != 0 || c2 != 0 {
		return false
	}
	return a.Persistent >= admitted && a.Helper >= helper && a.System >= system
}

// fleetAncestorObserver enables the fence only for the explicit delegated
// cgroup root, the one profile that executes runtimes (validCgroupProfile).
func fleetAncestorObserver(p Profile) func() (ancestorMemory, error) {
	if p.CgroupRoot != DelegatedCgroupRoot {
		return nil
	}
	return observeAncestorMemory
}

// ancestorCapacity refuses admission when the fleet's ancestor limits,
// freshly read from the host, cannot hold memoryMiB. It is a no-op unless
// the fleet runs on the explicit delegated cgroup root (the only profile
// that executes runtimes), and a read failure refuses.
func (f *PersistentFleet) ancestorCapacity(memoryMiB int64) error {
	if f.ancestorMemory == nil {
		return nil
	}
	limits, e := f.ancestorMemory()
	if e != nil {
		return e
	}
	if !limits.admits(memoryMiB, f.ancestorReserve) {
		return errors.Join(ErrBusy, ErrAncestorCapacity)
	}
	return nil
}

// ReserveAncestorMemory records the helper and node reservations of the
// installed resource policy. The initialized helper calls it once, before
// serving, when a policy is configured; it never raises a limit.
func (f *PersistentFleet) ReserveAncestorMemory(helperBytes, nodeBytes uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if helperBytes == 0 || nodeBytes == 0 || f.ancestorReserve != (ancestorReservation{}) {
		return ErrInvalid
	}
	f.ancestorReserve = ancestorReservation{HelperBytes: helperBytes, NodeBytes: nodeBytes}
	return nil
}

// parseAncestorLimit accepts exactly one memory.max line: "max" or a
// canonical decimal byte count.
func parseAncestorLimit(raw string) (uint64, bool) {
	// resourceLimit rejects any further newline or space.
	if !strings.HasSuffix(raw, "\n") {
		return 0, false
	}
	return resourceLimit(strings.TrimSuffix(raw, "\n"))
}
