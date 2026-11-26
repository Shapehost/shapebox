//go:build linux

package hostruntime

import (
	"errors"
	"path/filepath"
)

// observeAncestorMemory reads memory.max of the persistent and smoke
// parents, the helper service and system.slice. It never writes, and an
// unreadable or malformed limit refuses admission rather than counting as
// unlimited.
func observeAncestorMemory() (ancestorMemory, error) {
	return observeAncestorMemoryAt(DelegatedCgroupRoot)
}

// observeAncestorMemoryAt reads the four limits around the helper cgroup
// directory helper (its persistent and smoke children, itself and its
// parent). Only tests pass anything but DelegatedCgroupRoot.
func observeAncestorMemoryAt(helper string) (ancestorMemory, error) {
	var a ancestorMemory
	for _, item := range []struct {
		dir    string
		target *uint64
	}{{filepath.Join(helper, "persistent"), &a.Persistent}, {filepath.Join(helper, "smoke"), &a.Smoke}, {helper, &a.Helper}, {filepath.Dir(helper), &a.System}} {
		if e := trusted(item.dir, true); e != nil {
			return a, e
		}
		raw, e := cgroupRead(filepath.Join(item.dir, "memory.max"))
		if e != nil {
			return a, e
		}
		limit, ok := parseAncestorLimit(raw)
		if !ok {
			return a, errors.New("invalid ancestor memory limit")
		}
		*item.target = limit
	}
	return a, nil
}
