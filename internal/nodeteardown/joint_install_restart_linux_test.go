//go:build integration

package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

func jointInstallBytes(t *testing.T, ip serviceinstall.Plan) []byte {
	t.Helper()
	raw, err := json.MarshalIndent(ip, "", "  ")
	if err != nil || len(raw)+1 > maxConfigFile {
		t.Fatal("invalid installation file", err)
	}
	return append(raw, '\n')
}

func jointInstallPath(t *testing.T, dir string) string {
	t.Helper()
	requirePairedScratch(t)
	var st unix.Stat_t
	mount, err := statxMountID(unix.AT_FDCWD, "/root")
	current, other := statxMountID(unix.AT_FDCWD, dir)
	if !cleanAbs(dir) || filepath.Dir(filepath.Dir(dir)) != "/root" || !trustedChain(dir) ||
		unix.Lstat(dir, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 ||
		err != nil || other != nil || current != mount {
		t.Fatal("expected a private joint review directory on the original tmpfs")
	}
	return filepath.Join(dir, "install.json")
}

// Keep the exact installer bytes bound by InstallPlanFileSHA256. The SQL
// supervisor independently compares the two installation observations.
func jointInstall(t *testing.T, q hostruntime.RecoveryInventoryRequest, public string, warm bool, dir, phase string) *fixture {
	t.Helper()
	wantEnrolled := ""
	if phase != "" && !warm {
		wantEnrolled = "1"
	}
	if phase != os.Getenv("SHAPEBOX_TEST_JOINT_PHASE") || os.Getenv("SHAPEBOX_TEST_JOINT_ENROLLED") != wantEnrolled {
		t.Fatal("inconsistent joint reviewer phase")
	}
	if phase == "" {
		return composedInstall(t, q, public, warm)
	}
	path := jointInstallPath(t, dir)
	data := q.Root.AllowedParent.Path
	switch {
	case phase == "first" && warm:
		f := composedInstall(t, q, public, warm)
		if err := WritePlanFile(path, jointInstallBytes(t, f.ip), ForbiddenOutputRoots(data)); err != nil {
			t.Fatal(err)
		}
		return f
	case phase == "first", phase == "second", phase == "command" && !warm:
		guardedComposedPaths(t, data)
	default:
		t.Fatal("unexpected joint reviewer phase")
	}

	raw, err := ReadProtectedFile(path, maxConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := serviceinstall.ParsePlan(raw)
	if err != nil || !bytes.Equal(raw, jointInstallBytes(t, ip)) || ip.Config.Installer.DataDir != data ||
		ip.Snapshot.MachineIDHash != q.OldGeneration.MachineIDHash ||
		ip.SmokeProfile == nil || ip.SmokeProfile.SHA256 != sum(dvJSON(t, q.FleetProfile)) ||
		ip.RuntimeTrust == nil || ip.RuntimeTrust.SHA256 != sum(dvJSON(t, map[string]string{"node_id": q.NodeID, "public_key": public})) {
		t.Fatal("unexpected original installation plan", err)
	}
	liveMount, err := statxMountID(unix.AT_FDCWD, data)
	if err != nil || ip.Snapshot.MountID != strconv.FormatUint(liveMount, 10) {
		t.Fatal("changed installation mount", err)
	}

	// Recreate only the fixture's host observations. Build must read the
	// original installed files, identity and journals left by the installing process.
	f := &fixture{t: t, root: "/", ip: ip, units: map[string]serviceinstall.ServiceState{}}
	for _, u := range []string{serviceinstall.NodeUnitName, serviceinstall.HelperUnitName, serviceinstall.NetworkUnitName} {
		f.units[u] = serviceinstall.ServiceState{LoadState: "not-found", ActiveState: "inactive"}
	}
	f.loadUnits()
	prod := ProductionEnvironment()
	f.env = Environment{
		Root: f.root, ServiceUID: serviceinstall.UID, ServiceGID: serviceinstall.GID,
		Units:  func(_ context.Context, u string) (serviceinstall.ServiceState, error) { return f.units[u], nil },
		Mounts: prod.Mounts, Lock: prod.Lock, Drain: serviceinstall.VerifyRuntimeWorkspaceDrained,
		CgroupRoot: "/sys/cgroup/helper", NetnsDir: "/run/netns",
	}
	f.live(func(h *liveHost) {
		h.MachineIDHash = q.OldGeneration.MachineIDHash
		h.MountID = strconv.FormatUint(liveMount, 10)
	})
	return f
}
