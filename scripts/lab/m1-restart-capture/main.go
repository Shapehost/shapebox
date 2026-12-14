// Command m1-restart-capture reads a private R2 snapshot or R4 metadata.
// No service control, network calls or reads of the agent's identity file.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/scripts/lab/internal/recoveryreview"
	"github.com/shapehost/shapebox/scripts/lab/m1review"
	"golang.org/x/sys/unix"
)

const nodeConfig = "/run/credentials/shapebox-node.service/node.json"
const helperConfig = "/etc/shapebox-services/helper.json"
const bound = "/var/lib/shapebox-node"

var refused = errors.New("incomplete service observation")
var digest = regexp.MustCompile("^[0-9a-f]{64}$")
var id = regexp.MustCompile("^[0-9a-f]{32}$")

type observation struct {
	recovery                           recoveryreview.Pins
	workspaceInode                     uint64
	target                             m1review.Target
	cpDigest, nodeDigest, helperDigest string
	cpUnit                             m1review.Unit
	cp, node, helper                   m1review.RunningUnit
}

func capture(read func() (observation, error), census func() ([]m1review.VMM, error), now func() time.Duration) (m1review.RestartSnapshot, error) {
	var empty m1review.RestartSnapshot
	a, err := read()
	if err != nil {
		return empty, refused
	}
	first, err := census()
	if err != nil || len(first) != 1 {
		return empty, refused
	}
	at := now()
	last, err := census()
	if err != nil || at <= 0 || !slices.Equal(first, last) {
		return empty, refused
	}
	b, err := read()
	if err != nil || a != b || !digest.MatchString(a.cpDigest) || !digest.MatchString(a.nodeDigest) || !digest.MatchString(a.helperDigest) {
		return empty, refused
	}
	return m1review.RestartSnapshot{
		Complete: true, At: at, Recovery: a.recovery, WorkspaceInode: a.workspaceInode, Target: a.target, ControlPlaneUnit: a.cpUnit,
		ControlPlaneSHA256: a.cpDigest, NodeConfigSHA256: a.nodeDigest, HelperConfigSHA256: a.helperDigest,
		ControlPlane: a.cp, Node: a.node, Helper: a.helper, Persistent: first,
	}, nil
}

// installedFile reads the root-owned format-4 install, never a link or
// a special file. The caller runs as root. Tests use the fixture owner.
func installedFile(path, active string, mode os.FileMode, limit int64, dst io.Writer) error {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return refused
	}
	defer f.Close()
	// The process path, if supplied, must name this open inode on both reads.
	// The installed path itself must never be a symlink.
	inspect := func() (os.FileInfo, error) {
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Mode() != mode || st.Size() < 1 || st.Size() > limit {
			return nil, refused
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 {
			return nil, refused
		}
		named, err := os.Lstat(path)
		if err != nil || !os.SameFile(st, named) {
			return nil, refused
		}
		if active != "" {
			running, err := os.Stat(active)
			if err != nil || !os.SameFile(st, running) {
				return nil, refused
			}
		}
		return st, nil
	}
	before, err := inspect()
	if err != nil {
		return refused
	}
	n, err := io.Copy(dst, io.LimitReader(f, limit+1))
	if err != nil || n != before.Size() {
		return refused
	}
	after, err := inspect()
	if err != nil || after.Size() != n || !before.ModTime().Equal(after.ModTime()) {
		return refused
	}
	return nil
}

func smallFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, refused
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return nil, refused
	}
	b, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(b) == 0 || len(b) > 65536 {
		return nil, refused
	}
	return b, nil
}

func systemShow(ctx context.Context, name, properties string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--all", "--no-pager", "--property="+properties, name)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	return cmd.Output()
}

func unit(ctx context.Context, name string) (m1review.Unit, m1review.RunningUnit, error) {
	var u m1review.Unit
	raw, err := systemShow(ctx, name, m1review.RunningProperties)
	if err != nil {
		return u, m1review.RunningUnit{}, refused
	}
	running, err := m1review.ParseRunningUnit(string(raw), 0, name)
	if err != nil {
		return u, m1review.RunningUnit{}, refused
	}
	body, err := smallFile("/etc/systemd/system/" + name)
	if err != nil {
		return u, m1review.RunningUnit{}, refused
	}
	return m1review.Unit{Name: name, SHA256: fmt.Sprintf("%x", sha256.Sum256(body)), NoDropIns: true}, running, nil
}

func same(path, other string, dir bool) bool {
	a, e := os.Stat(path)
	b, f := os.Lstat(other)
	return e == nil && f == nil && ((dir && b.IsDir()) || (!dir && b.Mode().IsRegular())) && os.SameFile(a, b)
}

func configuredNode(raw []byte) (string, error) {
	var cfg nodeclient.Config
	if json.Unmarshal(raw, &cfg) != nil || cfg.StateDirectory != bound || !id.MatchString(cfg.ExpectedNodeID) {
		return "", refused
	}
	// Match the exact representation written by installedNodeConfig.
	canonical, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil || !slices.Equal(raw, canonical) {
		return "", refused
	}
	return cfg.ExpectedNodeID, nil
}

// Open each component relative to its protected parent. Never enumerate
// directories or read any registry or workspace contents.
func withRecovery(o observation, data string, uid, stateGID, parentGID uint32) (observation, error) {
	seen := make(map[uint64]bool)
	open := func(parent int, name string) (int, unix.Stat_t, error) {
		var st unix.Stat_t
		fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, st, refused
		}
		if unix.Fstat(fd, &st) != nil || st.Mode&07777 != 0700 || st.Uid != uid ||
			uint64(st.Dev) != o.target.DataDevice || st.Ino == 0 || seen[st.Ino] {
			unix.Close(fd)
			return -1, st, refused
		}
		seen[st.Ino] = true
		return fd, st, nil
	}
	root, d, err := open(unix.AT_FDCWD, data)
	if err != nil {
		return observation{}, refused
	}
	defer unix.Close(root)
	if d.Ino != o.target.DataInode || o.target.DataDevice == 0 {
		return observation{}, refused
	}
	registry, state, err := open(root, "recovery-registry")
	if err != nil {
		return observation{}, refused
	}
	defer unix.Close(registry)
	runtime, parent, err := open(root, "release-n-runtime")
	if err != nil {
		return observation{}, refused
	}
	defer unix.Close(runtime)
	if state.Gid != stateGID || parent.Gid != parentGID {
		return observation{}, refused
	}
	workspace, w, err := open(runtime, "workspace")
	if err != nil {
		return observation{}, refused
	}
	defer unix.Close(workspace)
	if w.Gid != parentGID {
		return observation{}, refused
	}
	o.recovery = recoveryreview.Pins{StateInode: state.Ino, ParentInode: parent.Ino}
	o.workspaceInode = w.Ino
	return o, nil
}

func hostIdentity(ctx context.Context, data, agent string, recovery, r4 bool) (observation, error) {
	var o observation
	if (data != "/var/lib/shapebox" && data != "/var/lib/agents-cloud") || !digest.MatchString(agent) {
		return o, refused
	}
	t := &o.target
	t.Binary = "/opt/shapebox-services/releases/" + agent + "/node-agent"
	// Reuse the installer to observe identity only. Capacity admission is separate.
	cfg := installer.Config{DataDir: data, MinDiskBytes: 1, MinMemoryBytes: 1, Artifacts: []installer.Artifact{{Kind: "node-agent", Path: t.Binary, SHA256: agent}}}
	s, err := installer.Observe(ctx, cfg)
	if err != nil || s.Status != "PreflightPassed" || len(s.Artifacts) != 1 || s.Artifacts[0].SHA256 != agent {
		return o, refused
	}
	t.AgentSHA256 = s.Artifacts[0].SHA256
	t.MachineIDHash, t.BootID, t.FilesystemUUID, t.MountID = s.MachineIDHash, s.BootID, s.FilesystemUUID, s.MountID
	t.DataDevice, t.DataInode = s.DataDevice, s.DataInode
	if r4 && installer.ValidateRuntimeWorkspace(s, data+"/service-agent") != nil {
		return observation{}, refused
	}
	if recovery {
		o, err = withRecovery(o, data, 0, 61002, 0)
		if err != nil || installer.ValidateRuntimeWorkspace(s, data+"/recovery-registry") != nil ||
			installer.ValidateRuntimeWorkspace(s, data+"/release-n-runtime") != nil ||
			installer.ValidateRuntimeWorkspace(s, data+"/release-n-runtime/workspace") != nil {
			return observation{}, refused
		}
	}
	return o, nil
}

func readHost(ctx context.Context, data, agent string, recovery bool) (observation, error) {
	o, err := hostIdentity(ctx, data, agent, recovery, false)
	if err != nil {
		return observation{}, refused
	}
	t := &o.target
	o.cpUnit, o.cp, err = unit(ctx, "shapebox-control-plane.service")
	if err != nil {
		return o, refused
	}
	t.Node, o.node, err = unit(ctx, "shapebox-node.service")
	if err != nil {
		return o, refused
	}
	t.Helper, o.helper, err = unit(ctx, "shapebox-helper.service")
	if err != nil {
		return o, refused
	}
	return withBindings(o, "", data)
}

// Compare the running services with their installed files. root is empty
// on the host. A temporary root lets tests exercise these exact joins.
func withBindings(o observation, root, data string) (observation, error) {
	t := &o.target
	process := func(pid int) string { return root + "/proc/" + strconv.Itoa(pid) }
	cp := sha256.New()
	if installedFile(root+"/opt/shapebox/bin/control-plane", process(o.cp.PID)+"/exe", 0755, release.MaxFileBytes, cp) != nil {
		return observation{}, refused
	}
	if !same(process(o.node.PID)+"/exe", root+t.Binary, false) ||
		!same(process(o.helper.PID)+"/exe", root+t.Binary, false) {
		return o, refused
	}
	t.NodeConfig, t.HelperConfig = nodeConfig, helperConfig
	t.HostState, t.BoundState = filepath.Join(data, "service-agent"), bound
	if !same(process(o.node.PID)+"/root"+bound, root+t.HostState, true) {
		return o, refused
	}
	helper := sha256.New()
	if installedFile(root+helperConfig, process(o.helper.PID)+"/root"+helperConfig, 0600, 65536, helper) != nil {
		return o, refused
	}
	// Inspect only the non-secret node configuration. Never open tickets,
	// session state, keys or the node identity file.
	var config bytes.Buffer
	if installedFile(root+"/etc/shapebox-services/node.json", "", 0600, 65536, &config) != nil {
		return observation{}, refused
	}
	raw := config.Bytes()
	active, err := smallFile(process(o.node.PID) + "/root" + nodeConfig)
	if err != nil || !slices.Equal(raw, active) {
		return o, refused
	}
	t.NodeID, err = configuredNode(raw)
	if err != nil {
		return observation{}, refused
	}
	o.helperDigest = fmt.Sprintf("%x", helper.Sum(nil))
	o.cpDigest = fmt.Sprintf("%x", cp.Sum(nil))
	o.nodeDigest = fmt.Sprintf("%x", sha256.Sum256(raw))
	return o, nil
}

func monotonic() time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}

// A namespace match is necessary, but an operator must still establish
// that PID 1 is the intended host's init and procfs is unrestricted.
func hostView(proc string) bool {
	name, err := smallFile(proc + "/1/comm")
	if err != nil || string(name) != "systemd\n" {
		return false
	}
	for _, ns := range []string{"mnt", "pid", "cgroup"} {
		init, err1 := os.Stat(proc + "/1/ns/" + ns)
		self, err2 := os.Stat(proc + "/self/ns/" + ns)
		if err1 != nil || err2 != nil || !os.SameFile(init, self) {
			return false
		}
	}
	return true
}

func run(args []string, w io.Writer) error {
	r4 := len(args) > 0 && args[0] == "--r4-metadata"
	if r4 {
		args = args[1:]
	}
	recovery := len(args) == 3 && args[2] == "--recovery"
	if (len(args) != 2 && !recovery) || !digest.MatchString(args[1]) || (args[0] != "/var/lib/shapebox" && args[0] != "/var/lib/agents-cloud") || os.Geteuid() != 0 || !hostView("/proc") {
		return refused
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if r4 {
		o, err := hostIdentity(ctx, args[0], args[1], recovery, true)
		if err != nil {
			return refused
		}
		receipt, err := r4Metadata(o, "", args[0], func(name, properties string) ([]byte, error) {
			return systemShow(ctx, name, properties)
		}, readMarker, monotonic)
		if err != nil || ctx.Err() != nil {
			return refused
		}
		return json.NewEncoder(w).Encode(receipt)
	}
	snapshot, err := capture(
		func() (observation, error) { return readHost(ctx, args[0], args[1], recovery) },
		func() ([]m1review.VMM, error) { return m1review.PersistentCensus(os.DirFS("/proc")) },
		monotonic,
	)
	if err != nil || ctx.Err() != nil {
		return refused
	}
	return json.NewEncoder(w).Encode(snapshot)
}

func main() {
	if run(os.Args[1:], os.Stdout) != nil {
		fmt.Fprintln(os.Stderr, "service observation refused")
		os.Exit(1)
	}
}
