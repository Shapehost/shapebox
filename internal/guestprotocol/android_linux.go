//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image/png"

	"github.com/shapehost/shapebox/internal/androidruntime"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var errAndroid = errors.New("Android readiness unconfirmed")

type linuxAndroidBackend struct {
	storage func([]byte) error
	paths   func(androidContainer) error
	screen  func(context.Context) ([]byte, error)
	run     func(context.Context, string, ...string) ([]byte, error)
	read    func(string) ([]byte, error)
}

func androidRead(path string) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, errAndroid
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, MaxFrame+1))
	if e != nil || len(b) > MaxFrame {
		return nil, errAndroid
	}
	return b, nil
}

// ServeWithAndroidReadiness adds observation only. Image qualification remains a
// separate host authority; enabling this capability does not promote a template.
func ServeWithAndroidReadiness(ctx context.Context, l net.Listener, profilePath string) error {
	f, e := os.OpenFile(profilePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		l.Close()
		return errAndroid
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Size() < 1 || st.Size() > 4096 {
		l.Close()
		return errAndroid
	}
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	after, ae := f.Stat()
	if e != nil || ae != nil || len(b) > 4096 || after.Size() != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		l.Close()
		return errAndroid
	}
	var p AndroidProfile
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || !p.Valid() {
		l.Close()
		return errAndroid
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		l.Close()
		return errAndroid
	}
	raw, e := androidRead("/proc/sys/kernel/random/boot_id")
	boot := strings.TrimSpace(string(raw))
	if e != nil || !shutdownBoot.MatchString(boot) {
		l.Close()
		return errAndroid
	}
	support := &shutdownSupport{boot: boot, sync: syncShutdownFilesystems, poweroff: requestFirecrackerShutdown}
	a := &androidCoordinator{boot: boot, profile: p, backend: &linuxAndroidBackend{run: networkCommand, read: androidRead, screen: androidScreen, paths: androidBackingPaths, storage: androidruntime.VerifyStorageMounts}}
	return serveWithAndroid(ctx, l, SweepGuestFiles, func(ctx context.Context) (ownedPTY, error) { return NewPTYManager(ctx) }, support, nil, a)
}

type androidContainer struct {
	ID    string `json:"Id"`
	Image string
	State struct {
		Running   bool
		Pid       int
		StartedAt string
	}
	HostConfig struct {
		NetworkMode     string
		Privileged      bool
		PublishAllPorts bool
		SecurityOpt     []string
		Binds           []string
		Tmpfs           map[string]string
		VolumesFrom     []string
		PortBindings    map[string][]androidruntime.PortBinding
	}
	NetworkSettings struct {
		Ports map[string][]androidruntime.PortBinding
	}
	Mounts []struct {
		Type, Source, Destination string
		RW                        bool
	}
	GraphDriver struct {
		Name string
		Data map[string]string
	}
}

func (b *linuxAndroidBackend) container(ctx context.Context, p AndroidProfile, q AndroidObserveRequest) (androidContainer, error) {
	var c androidContainer
	raw, e := b.run(ctx, "/usr/bin/docker", "inspect", "--type", "container", p.Container)
	var list []androidContainer
	if e != nil || !androidruntime.InspectPublicationDisabled(raw) || json.Unmarshal(raw, &list) != nil || len(list) != 1 {
		return c, errAndroid
	}
	c = list[0]
	if c.ID != q.ContainerID || c.Image != p.ImageID || !c.State.Running || c.State.Pid <= 1 {
		return c, errAndroid
	}
	return c, nil
}

// These fixed guest-kernel interfaces carry no additional persistent disk.
// A filesystem name alone does not authorize mounting it at another target.
func androidKernelPseudoMount(fs, source, target, root string) bool {
	want := map[string]string{
		"securityfs": "/sys/kernel/security", "selinuxfs": "/sys/fs/selinux",
		"hugetlbfs": "/dev/hugepages", "debugfs": "/sys/kernel/debug",
		"fusectl": "/sys/fs/fuse/connections", "pstore": "/sys/fs/pstore",
		"bpf": "/sys/fs/bpf", "autofs": "/proc/sys/fs/binfmt_misc",
	}
	path, ok := want[fs]
	if !ok || path != target || root != "/" {
		return false
	}
	if fs == "autofs" {
		return source == "systemd-1"
	}
	return source == fs
}

func androidMountCoverage(raw []byte, p AndroidProfile) error {
	root, data := false, false
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		// Only ASCII spaces delimit mountinfo fields. Unicode whitespace is path data.
		f := strings.Split(line, " ")
		if slices.Contains(f, "") {
			return errAndroid
		}
		sep := -1
		for i, v := range f {
			if v == "-" {
				sep = i
				break
			}
		}
		if len(f) < 10 || sep < 6 || len(f) < sep+4 {
			return errAndroid
		}
		target, fs, source := f[4], f[sep+1], f[sep+2]
		rw := false
		for _, v := range strings.Split(f[5], ",") {
			if v == "rw" {
				rw = true
			}
		}
		if strings.Contains(target, "\\") {
			return errAndroid
		}
		if target == "/" {
			if root || fs != "ext4" || (source != p.RootDevice && source != "/dev/root") || f[3] != "/" || !rw {
				return errAndroid
			}
			root = true
			continue
		}
		if target == "/data" {
			if data || fs != "ext4" || source != p.DataDevice || f[3] != "/" || !rw {
				return errAndroid
			}
			data = true
			continue
		}
		if target == "/data/android" || target == "/data/runtime" || target == "/data/runtime/docker" || target == "/data/runtime/containerd" || strings.HasPrefix(target, "/data/android/") || strings.HasPrefix(target, "/data/runtime/containerd/") {
			return errAndroid
		}
		if strings.HasPrefix(target, "/data/runtime/docker/") && (fs != "overlay" || !rw || !strings.HasSuffix(target, "/merged")) {
			return errAndroid
		}
		if !rw {
			continue
		}
		switch fs {
		case "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup2", "devpts", "mqueue", "binder":
		case "securityfs", "selinuxfs", "hugetlbfs", "debugfs", "fusectl", "pstore", "bpf", "autofs":
			if !androidKernelPseudoMount(fs, source, target, f[3]) {
				return errAndroid
			}
		case "nsfs":
			if !regexp.MustCompile(`^/run/docker/netns/[0-9a-f]{12,64}$`).MatchString(target) {
				return errAndroid
			}
		case "overlay":
			if !strings.HasPrefix(target, "/data/runtime/docker/overlay2/") || !strings.HasSuffix(target, "/merged") {
				return errAndroid
			}
			seen := map[string]bool{}
			for _, opt := range strings.Split(f[sep+3], ",") {
				if strings.HasPrefix(opt, "upperdir=") || strings.HasPrefix(opt, "workdir=") {
					parts := strings.SplitN(opt, "=", 2)
					if seen[parts[0]] {
						return errAndroid
					}
					seen[parts[0]] = true
					v := parts[1]
					if !strings.HasPrefix(v, "/data/runtime/docker/overlay2/") || filepath.Clean(v) != v {
						return errAndroid
					}
				}
			}
			if !seen["upperdir"] || !seen["workdir"] {
				return errAndroid
			}
		default:
			return errAndroid
		}
	}
	if !root || !data {
		return errAndroid
	}
	return nil
}
func androidStorage(c androidContainer, raw []byte, p AndroidProfile, verify func([]byte) error) error {
	if !androidruntime.ValidSecurityOptions(c.HostConfig.Privileged, c.HostConfig.SecurityOpt) || verify == nil || verify(raw) != nil {
		return errAndroid
	}
	// The container's only writable mount is the data-disk bind; Docker binds,
	// tmpfs, inherited volumes or anonymous volumes would add storage outside
	// the snapshot-covered set (or outside persistence entirely).
	if androidMountCoverage(raw, p) != nil || c.GraphDriver.Name != "overlay2" || len(c.Mounts) != 1 || len(c.HostConfig.Binds)+len(c.HostConfig.Tmpfs)+len(c.HostConfig.VolumesFrom) != 0 {
		return errAndroid
	}
	m := c.Mounts[0]
	b := androidruntime.ContainerBind
	if m.Type != "bind" || m.Source != b.Path || m.Destination != b.ContainerPath || !m.RW {
		return errAndroid
	}
	for _, k := range []string{"UpperDir", "WorkDir", "MergedDir"} {
		v := c.GraphDriver.Data[k]
		if !strings.HasPrefix(v, "/data/runtime/docker/overlay2/") || filepath.Clean(v) != v {
			return errAndroid
		}
	}
	return nil
}

// androidLoopback refuses any ADB exposure beyond guest loopback: host
// networking, publish-all, any configured or live Docker publication other than
// 127.0.0.1:5555 for 5555/tcp, and any observed ADB listener (5555 or 5037) on
// a wildcard, IPv6 or non-loopback address. ss observes listening sockets, not
// merely Docker's requested publication.
func androidLoopback(c androidContainer, raw []byte) bool {
	if c.HostConfig.NetworkMode != "bridge" || c.HostConfig.PublishAllPorts || !androidruntime.ValidPortBindings(c.HostConfig.PortBindings) || !androidruntime.ValidRuntimePorts(c.NetworkSettings.Ports, true) {
		return false
	}
	device, server, ok := androidruntime.ADBListeners(raw)
	return ok && device && server
}
func (b *linuxAndroidBackend) Observe(ctx context.Context, p AndroidProfile, q AndroidObserveRequest) (AndroidReadiness, error) {
	r := AndroidReadiness{Version: 1, Binding: q, ImageID: p.ImageID, Stage: "container"}
	c, e := b.container(ctx, p, q)
	if e != nil {
		return r, nil
	}
	r.Stage = "storage"
	if b.paths != nil && b.paths(c) != nil {
		return r, nil
	}
	raw, e := b.read("/proc/self/mountinfo")
	if e != nil || androidStorage(c, raw, p, b.storage) != nil {
		return r, nil
	}
	containerMounts, e := b.read("/proc/" + strconv.Itoa(c.State.Pid) + "/mountinfo")
	if e != nil || androidContainerMounts(containerMounts, c, p) != nil {
		return r, nil
	}
	r.Stage = "android"
	raw, e = b.run(ctx, "/usr/bin/docker", "exec", q.ContainerID, "/system/bin/getprop", "sys.boot_completed")
	if e != nil || strings.TrimSpace(string(raw)) != "1" {
		return r, nil
	}
	r.Stage = "binder"
	raw, e = b.run(ctx, "/usr/bin/docker", "exec", q.ContainerID, "/system/bin/service", "check", "activity")
	if e != nil || strings.TrimSpace(string(raw)) != "Service activity: found" {
		return r, nil
	}
	r.Stage = "adb"
	raw, e = b.run(ctx, "/usr/bin/ss", "-H", "-ltn")
	if e != nil || !androidLoopback(c, raw) {
		return r, nil
	}
	raw, e = b.run(ctx, "/usr/bin/adb", "-s", "127.0.0.1:5555", "shell", "getprop", "sys.boot_completed")
	if e != nil || strings.TrimSpace(string(raw)) != "1" {
		return r, nil
	}
	r.Stage = "display"
	raw, e = b.run(ctx, "/usr/bin/adb", "-s", "127.0.0.1:5555", "shell", "wm", "size")
	if e != nil {
		return r, nil
	}
	v := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(v, "Physical size: ") {
		return r, nil
	}
	parts := strings.Split(strings.TrimPrefix(v, "Physical size: "), "x")
	if len(parts) != 2 {
		return r, nil
	}
	w, e := strconv.Atoi(parts[0])
	if e != nil {
		return r, nil
	}
	h, e := strconv.Atoi(parts[1])
	if e != nil || w < 1 || h < 1 || w > 4096 || h > 4096 {
		return r, nil
	}
	if b.screen == nil {
		return r, errAndroid
	}
	shot, e := b.screen(ctx)
	if e != nil || len(shot) > 4*1024*1024 {
		return r, nil
	}
	cfg, e := png.DecodeConfig(bytes.NewReader(shot))
	if e != nil || w != 720 || h != 1280 || !((cfg.Width == 720 && cfg.Height == 1280) || (cfg.Width == 1280 && cfg.Height == 720)) {
		return r, nil
	}
	if _, e = png.Decode(bytes.NewReader(shot)); e != nil {
		return r, nil
	}
	// Recheck immutable container identity after all potentially racing probes.
	after, e := b.container(ctx, p, q)
	if e != nil || after.State.Pid != c.State.Pid {
		return r, errAndroid
	}
	r.Width = cfg.Width
	r.Height = cfg.Height
	r.Stage = "ready"
	r.Ready = true
	return r, nil
}

type androidScreenOutput struct {
	bytes.Buffer
	overflow bool
}

func (o *androidScreenOutput) Write(p []byte) (int, error) {
	if o.Len()+len(p) > 4*1024*1024 {
		o.overflow = true
		return 0, errAndroid
	}
	return o.Buffer.Write(p)
}
func androidScreen(ctx context.Context) ([]byte, error) {
	c := exec.CommandContext(ctx, "/usr/bin/adb", "-s", "127.0.0.1:5555", "exec-out", "screencap", "-p")
	c.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	c.WaitDelay = time.Second
	var out androidScreenOutput
	c.Stdout = &out
	c.Stderr = io.Discard
	if c.Run() != nil || out.overflow {
		return nil, errAndroid
	}
	return out.Bytes(), nil
}

func androidBackingPaths(c androidContainer) error {
	data, e := os.Stat("/data")
	if e != nil {
		return errAndroid
	}
	device := data.Sys().(*syscall.Stat_t).Dev
	paths := []string{"/data/android", "/data/runtime/docker", "/data/runtime/containerd"}
	for _, k := range []string{"UpperDir", "WorkDir", "MergedDir"} {
		paths = append(paths, c.GraphDriver.Data[k])
	}
	for _, p := range paths {
		resolved, e := filepath.EvalSymlinks(p)
		if e != nil || resolved != p {
			return errAndroid
		}
		st, e := os.Stat(p)
		if e != nil || !st.IsDir() {
			return errAndroid
		}
		if !strings.HasSuffix(p, "/merged") && st.Sys().(*syscall.Stat_t).Dev != device {
			return errAndroid
		}
	}
	return nil
}
func androidContainerMounts(raw []byte, c androidContainer, p AndroidProfile) error {
	root, data := false, false
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		// Only ASCII spaces delimit mountinfo fields. Unicode whitespace is path data.
		f := strings.Split(line, " ")
		if slices.Contains(f, "") {
			return errAndroid
		}
		sep := -1
		for i, v := range f {
			if v == "-" {
				sep = i
				break
			}
		}
		if sep < 6 || len(f) < sep+4 {
			return errAndroid
		}
		target, fs := f[4], f[sep+1]
		if strings.Contains(target, "\\") {
			return errAndroid
		}
		rw := false
		for _, v := range strings.Split(f[5], ",") {
			if v == "rw" {
				rw = true
			}
		}
		if target == "/" {
			if root || fs != "overlay" || !rw {
				return errAndroid
			}
			root = true
			options := map[string]string{}
			for _, v := range strings.Split(f[sep+3], ",") {
				kv := strings.SplitN(v, "=", 2)
				if len(kv) == 2 {
					options[kv[0]] = kv[1]
				}
			}
			if options["upperdir"] != c.GraphDriver.Data["UpperDir"] || options["workdir"] != c.GraphDriver.Data["WorkDir"] {
				return errAndroid
			}
			continue
		}
		if target == "/data" {
			if data || fs != "ext4" || f[sep+2] != p.DataDevice || f[3] != "/android" || !rw {
				return errAndroid
			}
			data = true
			continue
		}
		if strings.HasPrefix(target, "/data/") {
			return errAndroid
		}
		if target == "/etc/hosts" || target == "/etc/hostname" || target == "/etc/resolv.conf" {
			if fs != "ext4" || f[sep+2] != p.DataDevice || f[3] != "/runtime/docker/containers/"+c.ID+"/"+filepath.Base(target) {
				return errAndroid
			}
			continue
		}
		if !rw {
			continue
		}
		switch fs {
		case "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup2", "devpts", "mqueue", "binder":
		case "securityfs", "selinuxfs", "hugetlbfs", "debugfs", "fusectl", "pstore", "bpf", "autofs":
			if !androidKernelPseudoMount(fs, f[sep+2], target, f[3]) {
				return errAndroid
			}
		default:
			return errAndroid
		}
	}
	if !root || !data {
		return errAndroid
	}
	return nil
}
