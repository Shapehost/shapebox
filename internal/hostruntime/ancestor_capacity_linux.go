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
	var a ancestorMemory
	for _, item := range []struct {
		dir    string
		target *uint64
	}{{persistentCgroup, &a.Persistent}, {cgroupParent, &a.Smoke}, {DelegatedCgroupRoot, &a.Helper}, {filepath.Dir(DelegatedCgroupRoot), &a.System}} {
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
