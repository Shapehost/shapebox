package nodeteardown

import (
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// The preview can investigate only the existing paired inventory refusal.
// It never removes it from the plan or converts it to a retention decision.
func pairedWorkspacePath(data, workspace string, blockers []Unattributed, mounts []string) ([]string, bool) {
	if len(blockers) == 0 || len(blockers) > 2 {
		return nil, false
	}
	// A local fork also leaves snapshot-restores. Both remain blockers.
	pair := Unattributed{Object: workspace + "/paired-snapshots", Reason: ReasonInventoryRequired}
	restores := Unattributed{Object: workspace + "/snapshot-restores", Reason: ReasonInventoryRequired}
	if !slices.Contains(blockers, pair) || len(blockers) == 2 && !slices.Contains(blockers, restores) {
		return nil, false
	}
	return inventoryWorkspacePath(data, workspace, mounts)
}

func inventoryWorkspacePath(data, workspace string, mounts []string) ([]string, bool) {
	if len(mounts) == 0 {
		return nil, false
	}
	for _, p := range []string{data, workspace} {
		if !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p || !utf8.ValidString(p) || len(p) > 4096 || strings.Contains(p, "\\") || strings.IndexFunc(p, unicode.IsControl) >= 0 {
			return nil, false
		}
	}
	relative, ok := strings.CutPrefix(workspace, data+"/")
	if !ok {
		return nil, false
	}
	names := strings.Split(relative, "/")
	if len(names) > 32 {
		return nil, false
	}
	for _, mount := range mounts {
		// DATA itself may be a mount. Reject nested mounts including same-device
		// bind mounts on a workspace ancestor or anywhere in the inspected tree.
		if mount == workspace || strings.HasPrefix(mount, workspace+"/") ||
			strings.HasPrefix(mount, data+"/") && strings.HasPrefix(workspace, mount+"/") {
			return nil, false
		}
	}
	return names, true
}

func pairedUnitStopped(s serviceinstall.ServiceState, name string) bool {
	return s.LoadState == "loaded" && s.FragmentPath == serviceinstall.TeardownUnitDir+"/"+name &&
		s.DropInPaths == "" && s.MainPID == 0 && (s.ActiveState == "inactive" || s.ActiveState == "failed")
}
