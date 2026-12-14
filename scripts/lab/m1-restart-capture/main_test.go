package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/scripts/lab/m1review"
)

func TestBracketedRead(t *testing.T) {
	for _, fault := range []string{"", "first", "last", "restart", "unit changed", "cp changed", "node config changed", "helper config changed", "missing helper digest", "missing digest", "registry drift", "parent drift", "workspace drift", "lost mount", "empty", "many", "first census", "last census", "ticks", "moved", "clock"} {
		t.Run("read-"+fault, func(t *testing.T) {
			calls, scans := 0, 0
			read := func() (observation, error) {
				calls++
				if calls == 1 && fault == "first" || calls == 2 && fault == "last" {
					return observation{}, refused
				}
				o := observation{node: m1review.RunningUnit{PID: 70}, cpUnit: m1review.Unit{Name: "shapebox-control-plane.service"}}
				o.target.MountID = "42"
				o.recovery.StateInode, o.recovery.ParentInode, o.workspaceInode = 11, 12, 13
				o.cpDigest, o.nodeDigest = strings.Repeat("a", 64), strings.Repeat("b", 64)
				o.helperDigest = strings.Repeat("e", 64)
				if fault == "missing helper digest" {
					o.helperDigest = ""
				}
				if fault == "missing digest" {
					o.cpDigest = ""
				}
				if calls == 2 {
					switch fault {
					case "restart":
						o.node.PID++
					case "unit changed":
						o.cpUnit.SHA256 = "other"
					case "cp changed":
						o.cpDigest = strings.Repeat("c", 64)
					case "node config changed":
						o.nodeDigest = strings.Repeat("d", 64)
					case "helper config changed":
						o.helperDigest = strings.Repeat("f", 64)
					case "registry drift":
						o.recovery.StateInode++
					case "parent drift":
						o.recovery.ParentInode++
					case "workspace drift":
						o.workspaceInode++
					case "lost mount":
						o.target.MountID = ""
					}
				}
				return o, nil
			}
			census := func() ([]m1review.VMM, error) {
				scans++
				if scans == 1 && fault == "first census" || scans == 2 && fault == "last census" {
					return nil, refused
				}
				vm := m1review.VMM{PID: 10, StartTicks: 99, Cgroup: "persistent"}
				if fault == "many" {
					return []m1review.VMM{vm, vm}, nil
				}
				if fault == "empty" {
					return nil, nil
				}
				if scans == 2 {
					switch fault {
					case "ticks":
						vm.StartTicks++
					case "moved":
						vm.Cgroup = "other"
					}
				}
				return []m1review.VMM{vm}, nil
			}
			got, err := capture(read, census, func() time.Duration {
				if fault == "clock" {
					return 0
				}
				return 55 * time.Second
			})
			if fault != "" {
				if err == nil || got.Complete || got.Persistent != nil {
					t.Fatal("inconsistent observation accepted")
				}
				return
			}
			if err != nil || got.Recovery.StateInode != 11 || got.Recovery.ParentInode != 12 || got.WorkspaceInode != 13 ||
				got.ControlPlaneSHA256 != strings.Repeat("a", 64) || got.NodeConfigSHA256 != strings.Repeat("b", 64) ||
				got.HelperConfigSHA256 != strings.Repeat("e", 64) || calls != 2 || scans != 2 || !got.Complete || got.At != 55*time.Second || got.Node.PID != 70 || got.Target.MountID != "42" || got.Persistent[0].StartTicks != 99 {
				t.Fatal("missing snapshot evidence")
			}
		})
	}
}

func TestRecoveryMetadata(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	registry, runtime := data+"/recovery-registry", data+"/release-n-runtime"
	workspace := runtime + "/workspace"
	paths := []string{data, registry, runtime, workspace}
	for _, path := range paths {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	stat := func(path string) *syscall.Stat_t {
		t.Helper()
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Sys().(*syscall.Stat_t)
	}
	d, state, parent := stat(data), stat(registry), stat(runtime)
	var o observation
	o.target.DataDevice, o.target.DataInode = uint64(d.Dev), d.Ino
	got, err := withRecovery(o, data, d.Uid, state.Gid, parent.Gid)
	if err != nil || got.recovery.StateInode != state.Ino || got.recovery.ParentInode != parent.Ino ||
		got.workspaceInode != stat(workspace).Ino {
		t.Fatal("missing recovery metadata")
	}
	reject := func(input observation, uid, stateGID, parentGID uint32) {
		t.Helper()
		if got, err := withRecovery(input, data, uid, stateGID, parentGID); err != refused || got != (observation{}) {
			t.Fatal("invalid recovery metadata accepted")
		}
	}
	reject(o, d.Uid+1, state.Gid, parent.Gid)
	reject(o, d.Uid, state.Gid+1, parent.Gid)
	reject(o, d.Uid, state.Gid, parent.Gid+1)
	other := o
	other.target.DataDevice++
	reject(other, d.Uid, state.Gid, parent.Gid)
	other = o
	other.target.DataInode = state.Ino
	reject(other, d.Uid, state.Gid, parent.Gid)
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			if err := os.Chmod(path, 0755); err != nil {
				t.Fatal(err)
			}
			reject(o, d.Uid, state.Gid, parent.Gid)
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path, path+".saved"); err != nil {
				t.Fatal(err)
			}
			reject(o, d.Uid, state.Gid, parent.Gid)
			if err := os.Symlink(path+".saved", path); err != nil {
				t.Fatal(err)
			}
			reject(o, d.Uid, state.Gid, parent.Gid)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".saved", path); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNodeConfig(t *testing.T) {
	cfg := nodeclient.Config{ExpectedNodeID: strings.Repeat("a", 32), StateDirectory: bound}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if got, e := configuredNode(raw); e != nil || got != cfg.ExpectedNodeID {
		t.Fatal("valid node rejected")
	}
	for _, bad := range [][]byte{nil, append(bytes.Clone(raw), ' '), bytes.Replace(raw, []byte(bound), []byte("/different"), 1), bytes.Replace(raw, []byte(cfg.ExpectedNodeID), []byte("malformed"), 1)} {
		if got, e := configuredNode(bad); e == nil || got != "" {
			t.Fatal("malformed node accepted")
		}
	}
}

func TestFilesAndRefusals(t *testing.T) {
	d := t.TempDir()
	path, link := filepath.Join(d, "unit"), filepath.Join(d, "link")
	if err := os.WriteFile(path, []byte("unit body"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if b, e := smallFile(path); e != nil || string(b) != "unit body" {
		t.Fatal("read unit")
	}
	if same(path, link, false) || !same(link, path, false) || same(path, d, false) || !same(d, d, true) || same(path, path, true) {
		t.Fatal("identity mismatch")
	}
	for _, bad := range []string{d, link, path + ".missing"} {
		if _, e := smallFile(bad); e == nil {
			t.Fatal("bad path accepted")
		}
	}
	for _, n := range []int{0, 65537} {
		if err := os.WriteFile(path, make([]byte, n), 0600); err != nil {
			t.Fatal(err)
		}
		if _, e := smallFile(path); e == nil {
			t.Fatal("invalid size accepted")
		}
	}
	for _, args := range [][]string{nil, {"/var/lib/shapebox", "invalid"}, {"/wrong", strings.Repeat("0", 64)}, {"/var/lib/shapebox", strings.Repeat("0", 64), "--other"}} {
		var w bytes.Buffer
		if run(args, &w) == nil || w.Len() != 0 {
			t.Fatal("invalid arguments accepted")
		}
	}
	if _, e := readHost(context.Background(), "/tmp", strings.Repeat("0", 64), true); e == nil {
		t.Fatal("unapproved data path")
	}
	if monotonic() <= 0 {
		t.Fatal("clock unavailable")
	}
}

func TestInstallationBindings(t *testing.T) {
	root := t.TempDir()
	const data = "/var/lib/shapebox"
	var o observation
	o.cp.PID, o.node.PID, o.helper.PID = 20, 21, 22
	o.target.Binary = "/opt/shapebox-services/releases/fixture/node-agent"
	cfg := nodeclient.Config{ExpectedNodeID: strings.Repeat("a", 32), StateDirectory: bound}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, body []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(root+name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+name, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("/etc/shapebox-services/node.json", raw)
	write("/proc/21/root"+nodeConfig, raw)
	write(helperConfig, []byte("{}"))
	const binary = "/opt/shapebox/bin/control-plane"
	cp := bytes.Repeat([]byte("cp"), 65537)
	write(binary, cp)
	if err := os.Chmod(root+binary, 0755); err != nil {
		t.Fatal(err)
	}
	write(o.target.Binary, []byte("agent"))
	write(data+"/service-agent/fixture", []byte("fixture"))
	for name, target := range map[string]string{
		"/proc/20/exe":                 "/opt/shapebox/bin/control-plane",
		"/proc/21/exe":                 o.target.Binary,
		"/proc/22/exe":                 o.target.Binary,
		"/proc/21/root" + bound:        data + "/service-agent",
		"/proc/22/root" + helperConfig: helperConfig,
	} {
		if err := os.MkdirAll(filepath.Dir(root+name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(root+target, root+name); err != nil {
			t.Fatal(err)
		}
	}
	got, err := withBindings(o, root, data)
	if err != nil || got.cpDigest != fmt.Sprintf("%x", sha256.Sum256(cp)) || got.nodeDigest != fmt.Sprintf("%x", sha256.Sum256(raw)) ||
		got.helperDigest != fmt.Sprintf("%x", sha256.Sum256([]byte("{}"))) || got.target.NodeID != cfg.ExpectedNodeID || got.target.HostState != data+"/service-agent" {
		t.Fatal("valid process binding refused")
	}
	for name, mode := range map[string]os.FileMode{binary: 0755, helperConfig: 0600, "/etc/shapebox-services/node.json": 0600} {
		if err := os.Chmod(root+name, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := withBindings(o, root, data); err == nil {
			t.Fatalf("wrong mode accepted for %s", name)
		}
		if err := os.Chmod(root+name, mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []int{0, 65537} {
		write(helperConfig, make([]byte, n))
		if _, err := withBindings(o, root, data); err == nil {
			t.Fatal("invalid helper config size accepted")
		}
	}
	write(helperConfig, []byte("{}"))
	activeHelper := root + "/proc/22/root" + helperConfig
	if err := os.Rename(activeHelper, activeHelper+".old"); err != nil {
		t.Fatal(err)
	}
	write("/proc/22/root"+helperConfig, []byte("{}"))
	if _, err := withBindings(o, root, data); err == nil {
		t.Fatal("different helper config inode accepted")
	}
	if err := os.Rename(activeHelper+".old", activeHelper); err != nil {
		t.Fatal(err)
	}
	write("/proc/21/root"+nodeConfig, bytes.Replace(raw, []byte(cfg.ExpectedNodeID), []byte(strings.Repeat("b", 32)), 1))
	if _, err := withBindings(o, root, data); err == nil {
		t.Fatal("different active configuration accepted")
	}
	write("/proc/21/root"+nodeConfig, raw)
	for _, name := range []string{"/proc/20/exe", "/proc/21/exe", "/proc/22/exe", "/proc/21/root" + bound, "/proc/22/root" + helperConfig, "/etc/shapebox-services/node.json", "/proc/21/root" + nodeConfig} {
		p := root + name
		if err := os.Rename(p, p+".old"); err != nil {
			t.Fatal(err)
		}
		if _, err := withBindings(o, root, data); err == nil {
			t.Fatal("missing binding accepted", name)
		}
		if err := os.Rename(p+".old", p); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHostView(t *testing.T) {
	proc := t.TempDir()
	for _, p := range []string{"1", "self"} {
		if err := os.MkdirAll(proc+"/"+p+"/ns", 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(proc+p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("/1/comm", "systemd\n")
	for _, ns := range []string{"mnt", "pid", "cgroup"} {
		write("/1/ns/"+ns, "namespace")
		if hostView(proc) {
			t.Fatal("missing namespace accepted")
		}
		if err := os.Link(proc+"/1/ns/"+ns, proc+"/self/ns/"+ns); err != nil {
			t.Fatal(err)
		}
	}
	if !hostView(proc) {
		t.Fatal("host refused")
	}
	write("/1/comm", "other\n")
	if hostView(proc) {
		t.Fatal("wrong PID 1")
	}
	write("/1/comm", "systemd\n")
	if err := os.Remove(proc + "/self/ns/pid"); err != nil {
		t.Fatal(err)
	}
	write("/self/ns/pid", "namespace")
	if hostView(proc) {
		t.Fatal("different PID namespace accepted")
	}
}

// Simulate a path or process changing while the binary is being read.
type changeOnWrite func()

func (change changeOnWrite) Write(p []byte) (int, error) {
	change()
	return len(p), nil
}

func TestInstalledFile(t *testing.T) {
	d := t.TempDir()
	binary, active, other := d+"/binary", d+"/exe", d+"/replacement"
	for _, p := range []string{binary, other} {
		if err := os.WriteFile(p, []byte("same bytes"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(binary, active); err != nil {
		t.Fatal(err)
	}
	reject := func(path, process string, dst io.Writer) {
		t.Helper()
		if installedFile(path, process, 0755, release.MaxFileBytes, dst) != refused {
			t.Fatal("invalid executable accepted")
		}
	}
	reject(active, active, io.Discard)
	reject(d, active, io.Discard)
	reject(other, active, io.Discard)
	if err := os.Link(binary, d+"/alias"); err != nil {
		t.Fatal(err)
	}
	reject(binary, active, io.Discard)
	if err := os.Remove(d + "/alias"); err != nil {
		t.Fatal(err)
	}
	reject(binary, active, changeOnWrite(func() {
		if err := os.Remove(active); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, active); err != nil {
			t.Fatal(err)
		}
	}))
	reject(other, active, changeOnWrite(func() {
		if err := os.Rename(binary, other); err != nil {
			t.Fatal(err)
		}
	}))
	for _, size := range []int64{0, release.MaxFileBytes + 1} {
		if err := os.Truncate(other, size); err != nil {
			t.Fatal(err)
		}
		reject(other, active, changeOnWrite(func() { t.Fatal("read file with invalid size") }))
	}
}
