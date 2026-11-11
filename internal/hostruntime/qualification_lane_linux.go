//go:build linux

package hostruntime

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func qualificationFenceResidue(ctx context.Context, p Profile, id string) error {
	if e := checkFenceResidue(p); e != nil {
		return e
	}
	if e := absent("/run/netns/ac-qualification-" + id); e != nil {
		return ErrRecoveryRequired
	}
	// A never-started challenge must not have any network allocation journal.
	// Even a released allocation means this identity was previously executed.
	for _, suffix := range []string{".intent.json", ".active.json", ".released.json"} {
		if _, e := os.Lstat(filepath.Join(p.networkWorkspace, "persistent-network", id+suffix)); !os.IsNotExist(e) {
			return ErrRecoveryRequired
		}
	}
	network, e := NewPersistentNetwork(p.networkWorkspace, id, "ac-qualification-"+id)
	if e != nil {
		return e
	}
	return network.VerifyGone(ctx)
}

func qualificationIdleResidue(ctx context.Context, p Profile) error {
	if e := checkFenceResidue(p); e != nil {
		return e
	}
	namespaces, e := os.Open("/run/netns")
	if e == nil {
		entries, readErr := namespaces.ReadDir(2049)
		namespaces.Close()
		if readErr != nil && readErr != io.EOF || len(entries) > 2048 {
			return ErrRecoveryRequired
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), "ac-qualification-") {
				return ErrRecoveryRequired
			}
		}
	} else if !os.IsNotExist(e) {
		return ErrRecoveryRequired
	}
	lock, e := poolLock(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	entries, e := readPool(p.networkWorkspace)
	if e != nil {
		return e
	}
	if e = qualificationPoolClear(entries); e != nil {
		return e
	}
	return qualificationPoolInventory(ctx, p.networkWorkspace, entries, nil)
}

func qualificationPoolClear(entries map[string]poolEntry) error {
	for _, entry := range entries {
		if strings.HasPrefix(entry.Claim.Namespace, "ac-qualification-") && !entry.Released {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// The caller holds the shared allocator lock. This is the same exact-owned
// firewall/link/route proof used before allocation, but with no candidate names
// and no mutations. Missing journals must not make orphan kernel objects safe.
func qualificationPoolInventory(ctx context.Context, workspace string, entries map[string]poolEntry, executor func(context.Context, string, string, ...string) ([]byte, error)) error {
	owner, e := poolOwner()
	if e != nil {
		return e
	}
	inspect := &PersistentNetwork{workspace: workspace, net: &smokeNetwork{executor: executor}}
	_, e = inspect.preflightInventory(ctx, entries, owner, false)
	return e
}
