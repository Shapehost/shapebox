//go:build linux

package m3teardown

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

var loopDevice = regexp.MustCompile(`^/dev/loop[0-9]{1,3}$`)

// parseMountinfo returns every entry of a /proc/self/mountinfo text.
func parseMountinfo(text string) ([]struct {
	Point string
	LabMount
}, error) {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	var out []struct {
		Point string
		LabMount
	}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		f, t := strings.Fields(left), strings.Fields(right)
		if !ok || len(f) < 6 || len(t) < 3 {
			return nil, errors.New("invalid mount inventory")
		}
		out = append(out, struct {
			Point string
			LabMount
		}{r.Replace(f[4]), LabMount{MountID: f[0], Device: f[2], Source: r.Replace(t[1]), FSType: t[0], Options: strings.Split(f[5], ","), SuperOptions: strings.Split(t[2], ",")}})
	}
	return out, nil
}

func (linuxHost) LabFS(ctx context.Context) (LabFSState, error) {
	var s LabFSState
	if m5() == nil || !loopDevice.MatchString(m5().LoopDevice) {
		return s, errors.New("lab filesystem outside teardown scope")
	}
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return s, err
	}
	entries, err := parseMountinfo(string(b))
	if err != nil {
		return s, err
	}
	for _, m := range entries {
		switch {
		case m.Point == labMount():
			s.Mounts = append(s.Mounts, m.LabMount)
		case under(m.Point, labMount()):
			s.Nested = append(s.Nested, m.Point)
		case m.Point == DataRoot:
			s.DataMount = m.LabMount
			s.DataMounts++
		}
	}
	// The device is the data-fs receipt's or the post-reset plan's own
	// losetup output (coldLoop). It only selects a /sys/block entry: the
	// sysfs path is built from the directory entry's name read here, never
	// from the device string.
	dev := labLoopDevice()
	if !loopDevice.MatchString(dev) {
		return s, errors.New("loop device outside teardown scope")
	}
	names, err := readNames("/sys/block")
	if err != nil {
		return s, err
	}
	for _, n := range names {
		if "/dev/"+n != dev {
			continue
		}
		sysLoop := "/sys/block/" + n
		if v, err := os.ReadFile(sysLoop + "/loop/backing_file"); err == nil {
			s.LoopBacking = strings.TrimSpace(string(v))
		} else if !os.IsNotExist(err) {
			return s, err
		}
		if v, err := os.ReadFile(sysLoop + "/queue/discard_max_bytes"); err == nil {
			s.LoopDiscard = strings.TrimSpace(string(v))
		}
		if v, err := os.ReadFile(sysLoop + "/ro"); err == nil {
			s.LoopReadOnly = strings.TrimSpace(string(v))
		}
	}
	// Every loop device backed by the image, from sysfs (what losetup -j
	// reports), including a device that still holds the unlinked file.
	seen := map[string]bool{}
	for _, n := range names {
		if !strings.HasPrefix(n, "loop") {
			continue
		}
		v, err := os.ReadFile("/sys/block/" + n + "/loop/backing_file")
		if err != nil {
			continue
		}
		back := strings.TrimSpace(string(v))
		if back == m5().Image || back == m5().Image+" (deleted)" {
			seen["/dev/"+n] = true
		}
	}
	if _, err := os.Lstat(m5().Image); err == nil {
		out, err := run(ctx, 20*time.Second, 64<<10, "/usr/sbin/losetup", "-j", m5().Image)
		if err != nil {
			return s, err
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if dev, _, ok := strings.Cut(line, ":"); ok && dev != "" {
				seen[dev] = true
			}
		}
	}
	for d := range seen {
		s.LoopsForImage = append(s.LoopsForImage, d)
	}
	sort.Strings(s.LoopsForImage)
	var st unix.Statfs_t
	if err = unix.Statfs(DataRoot, &st); err != nil {
		return s, err
	}
	s.DataFree = st.Bavail * uint64(st.Frsize)
	// The post-reset shape mounts the lab filesystem read-only and reads no
	// quota report there (F.2 never ran for it; the project goes with the
	// image).
	if len(s.Mounts) == 1 && coldForm() == nil {
		out, err := run(ctx, 30*time.Second, 1<<20, "/usr/sbin/xfs_quota", "-x", "-c", "report -p -b -i -N -n", labMount())
		if err != nil {
			return s, err
		}
		for _, line := range strings.Split(string(out), "\n") {
			if f := strings.Fields(line); len(f) > 0 && f[0] == "#"+strconv.Itoa(G4Project) {
				s.ProjectRows = append(s.ProjectRows, line)
			}
		}
	}
	names2 := []string{"/etc/fstab"}
	for _, d := range []string{UnitDir, "/run/systemd/system"} {
		ns, err := readNames(d)
		if err != nil && !os.IsNotExist(err) {
			return s, err
		}
		for _, n := range ns {
			if strings.HasSuffix(n, ".mount") || strings.HasSuffix(n, ".automount") {
				names2 = append(names2, d+"/"+n)
			}
		}
	}
	for _, p := range names2 {
		v, err := os.ReadFile(p)
		if os.IsNotExist(err) {
			continue
		} else if err != nil {
			return s, err
		}
		for _, line := range strings.Split(string(v), "\n") {
			if t := strings.TrimSpace(line); !strings.HasPrefix(t, "#") && (strings.Contains(t, m5().Image) || strings.Contains(t, labMount()) || strings.Contains(t, m5().ImageDir)) {
				s.Persistent = append(s.Persistent, p+": "+t)
			}
		}
	}
	return s, nil
}

func (linuxHost) UnmountLab(ctx context.Context) error {
	if m5() == nil {
		return errors.New("lab filesystem outside teardown scope")
	}
	_, err := run(ctx, 120*time.Second, 64<<10, "/usr/bin/umount", labMount())
	return err
}

func (linuxHost) DetachLoop(ctx context.Context) error {
	if m5() == nil || !loopDevice.MatchString(labLoopDevice()) {
		return errors.New("loop device outside teardown scope")
	}
	_, err := run(ctx, 60*time.Second, 64<<10, "/usr/sbin/losetup", "-d", labLoopDevice())
	return err
}

func (linuxHost) AttachLabReadOnly(ctx context.Context) (string, error) {
	if m5() == nil || coldForm() == nil {
		return "", errors.New("read-only lab attach outside the post-reset shape")
	}
	return attachReadOnly(ctx, m5().Image)
}

func (linuxHost) MountLabReadOnly(ctx context.Context, device string) error {
	if m5() == nil || coldForm() == nil {
		return errors.New("read-only lab mount outside the post-reset shape")
	}
	return mountReadOnly(ctx, device, labMount())
}

// attachReadOnly runs losetup --find --show --read-only of image and returns
// the device it printed.
func attachReadOnly(ctx context.Context, image string) (string, error) {
	out, err := run(ctx, 60*time.Second, 4<<10, "/usr/sbin/losetup", "--find", "--show", "--read-only", image)
	if err != nil {
		return "", err
	}
	dev := strings.TrimSpace(string(out))
	if !loopDevice.MatchString(dev) {
		return "", fmt.Errorf("losetup printed %q, not a loop device", dev)
	}
	return dev, nil
}

// labLogLine is xfs_logprint's summary of the log it read.
var labLogLine = regexp.MustCompile(`(?m)^\s*log tail: ([0-9]+) head: ([0-9]+) state: <([A-Z]+)>\s*$`)

// parseLogprint reads xfs_logprint -t output: the tail, head and state, and
// every logged item of every transaction between the tail and the head. An
// item is a line at column 0 after a TRANS: line ("BUF: …", "INO: …",
// "DQ : …", …); a superblock item is a BUF: item whose indented lines name
// "SUPER Block Buffer:" (what log covering and a freeze write).
func parseLogprint(out []byte) (LabLog, error) {
	m := labLogLine.FindAllSubmatch(out, -1)
	if len(m) != 1 {
		return LabLog{}, fmt.Errorf("xfs_logprint printed %d log summaries", len(m))
	}
	l := LabLog{Tail: string(m[0][1]), Head: string(m[0][2]), State: string(m[0][3])}
	inTrans, item, super := false, "", false
	end := func() {
		switch {
		case item == "":
		case strings.HasPrefix(item, "BUF:") && super:
			l.SuperblockItems++
		default:
			l.OtherItems++
			if l.FirstOther == "" {
				l.FirstOther = strings.Fields(item)[0]
			}
		}
		item, super = "", false
	}
	for _, line := range strings.Split(string(out), "\n") {
		switch {
		case strings.TrimSpace(line) == "":
		case strings.HasPrefix(line, "LOG REC AT ") || strings.HasPrefix(line, "====="):
			end()
			inTrans = false
		case strings.HasPrefix(line, "TRANS:"):
			end()
			inTrans = true
			l.Transactions++
		case !inTrans:
		case line[0] != ' ' && line[0] != '\t':
			end()
			item = line
		case item != "" && strings.TrimSpace(line) == "SUPER Block Buffer:":
			super = true
		}
	}
	end()
	return l, nil
}

// labLog runs xfs_logprint -t on device (it only reads the log).
func labLog(ctx context.Context, device string) (LabLog, error) {
	if !loopDevice.MatchString(device) {
		return LabLog{}, errors.New("loop device outside teardown scope")
	}
	out, err := run(ctx, 120*time.Second, 64<<20, "/usr/sbin/xfs_logprint", "-t", device)
	if err != nil {
		return LabLog{}, err
	}
	return parseLogprint(out)
}

func (linuxHost) LabLog(ctx context.Context, device string) (LabLog, error) {
	if m5() == nil || coldForm() == nil {
		return LabLog{}, errors.New("lab log read outside the post-reset shape")
	}
	return labLog(ctx, device)
}

// mountReadOnly mounts the XFS on device at point with coldMountOptions.
func mountReadOnly(ctx context.Context, device, point string) error {
	if !loopDevice.MatchString(device) {
		return errors.New("loop device outside teardown scope")
	}
	_, err := run(ctx, 120*time.Second, 64<<10, "/usr/bin/mount", "-t", "xfs", "-o", coldMountOptions, device, point)
	return err
}

func (linuxHost) ForwardingNotPreparedAfterReboot(ctx context.Context) (json.RawMessage, error) {
	if coldForm() == nil {
		return nil, errors.New("post-reboot forwarding check outside the post-reset shape")
	}
	if coldLoss() {
		return snapshotJSON(serviceinstall.VerifyIPv4ForwardingNotPreparedAfterRebootFromPlan(ctx, NetworkConfig, servicePlanPath(), BootID))
	}
	return snapshotJSON(serviceinstall.VerifyIPv4ForwardingNotPreparedAfterReboot(ctx, NetworkConfig, BootID))
}

func (linuxHost) RuntimeResidueAbsent(ctx context.Context) error {
	if !coldLoss() {
		return errors.New("runtime residue check alone outside the accept-loss route")
	}
	return serviceinstall.VerifyForwardingRuntimeResidueAbsent(ctx)
}

func (linuxHost) RuntimeDrainedExcept(ctx context.Context, skip []string, held string) error {
	return serviceinstall.VerifyForwardingRuntimeDrainedExceptHeld(ctx, skip, held)
}

func (linuxHost) UnitDetail(ctx context.Context, unit string) (UnitDetail, error) {
	var d UnitDetail
	if !knownUnits[unit] {
		return d, errors.New("unit outside teardown scope")
	}
	b, err := run(ctx, 20*time.Second, 64<<10, "/usr/bin/systemctl", "show", unit, "--no-pager", "--property=Result,NRestarts,ExecMainCode,ExecMainStatus,ExecMainPID,ExecMainStartTimestampMonotonic")
	if err != nil {
		return d, err
	}
	return parseUnitDetail(b)
}

func parseUnitDetail(b []byte) (UnitDetail, error) {
	var d UnitDetail
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || seen[k] {
			return d, errors.New("invalid unit detail")
		}
		seen[k] = true
		var err error
		switch k {
		case "Result":
			d.Result = v
		case "NRestarts":
			d.NRestarts, err = strconv.Atoi(v)
		case "ExecMainCode":
			d.ExecMainCode, err = strconv.Atoi(v)
		case "ExecMainStatus":
			d.ExecMainStatus, err = strconv.Atoi(v)
		case "ExecMainPID":
			d.ExecMainPID, err = strconv.Atoi(v)
		case "ExecMainStartTimestampMonotonic":
			d.ExecMainStartMonotonic, err = strconv.ParseUint(v, 10, 64)
		default:
			return d, fmt.Errorf("unexpected unit property %s", k)
		}
		if err != nil {
			return d, err
		}
	}
	if len(seen) != 6 {
		return d, errors.New("incomplete unit detail")
	}
	return d, nil
}

func (linuxHost) TransitionState(ctx context.Context) (TransitionState, error) {
	var s TransitionState
	b, err := psql(ctx, DatabaseName, transitionSQL)
	if err != nil {
		return s, err
	}
	return s, decodeOne(bytes.TrimSpace(b), &s)
}

func (linuxHost) AbandonState(ctx context.Context) (AbandonCP, error) {
	var s AbandonCP
	b, err := psql(ctx, DatabaseName, abandonSQL)
	if err != nil {
		return s, err
	}
	return s, decodeOne(bytes.TrimSpace(b), &s)
}

func (linuxHost) DeadNodeState(ctx context.Context) (DeadNodeEvidence, error) {
	var s DeadNodeEvidence
	q, err := deadNodeSQL()
	if err != nil {
		return s, err
	}
	b, err := psql(ctx, DatabaseName, q)
	if err != nil {
		return s, err
	}
	return s, decodeOne(bytes.TrimSpace(b), &s)
}

func (linuxHost) WorkspaceDrainedExcept(ctx context.Context, skip []string, held string) error {
	if held != "" {
		return serviceinstall.VerifyForwardingWorkspaceDrainedExceptHeld(ctx, skip, held)
	}
	return serviceinstall.VerifyForwardingWorkspaceDrainedExcept(ctx, skip)
}

func (linuxHost) ForwardingPreparedExceptHeld(ctx context.Context, held string) (HeldNetwork, error) {
	h, err := serviceinstall.VerifyIPv4ForwardingPreparedExceptHeld(ctx, NetworkConfig, held)
	if err != nil {
		return HeldNetwork{}, err
	}
	return HeldNetwork{ID: h.ID, Namespace: h.Namespace, Slot: h.Slot, HostLink: h.HostLink, HostIfIndex: h.HostIfIndex, HostAddress: h.HostAddress,
		HostTable: h.HostTable, HostPolicySHA256: h.HostPolicySHA256, NamespacePolicySHA256: h.NamespacePolicySHA256, GuestRoute: h.GuestRoute}, nil
}

func (linuxHost) WorkspaceDrainedExceptStaged(ctx context.Context, skip []string, staged string) error {
	return serviceinstall.VerifyForwardingWorkspaceDrainedExceptStaged(ctx, skip, staged)
}

func stagedFromProduct(h hostruntime.StagedPersistentNetwork) StagedNetwork {
	return StagedNetwork{ID: h.ID, Namespace: h.Namespace, Slot: h.Slot, Owner: h.Owner, HostLink: h.HostLink, HostIfIndex: h.HostIfIndex, HostAddress: h.HostAddress,
		HostTable: h.HostTable, InnerIfIndex: h.InnerIfIndex, TapIfIndex: h.TapIfIndex, TapMAC: h.TapMAC, NamespaceDevice: h.NamespaceDevice, NamespaceInode: h.NamespaceInode,
		HostPolicySHA256: h.HostPolicySHA256, NamespacePolicySHA256: h.NamespacePolicySHA256, ClaimSHA256: h.ClaimSHA256}
}

func (linuxHost) ForwardingPreparedExceptStaged(ctx context.Context, staged string) (StagedNetwork, error) {
	h, err := serviceinstall.VerifyIPv4ForwardingPreparedExceptStaged(ctx, NetworkConfig, staged)
	if err != nil {
		return StagedNetwork{}, err
	}
	return stagedFromProduct(h), nil
}

func (linuxHost) ReleaseStagedNetwork(ctx context.Context, staged string, s StagedNetwork) error {
	want := hostruntime.StagedPersistentNetwork{ID: s.ID, Namespace: s.Namespace, Slot: s.Slot, Owner: s.Owner, HostLink: s.HostLink, HostIfIndex: s.HostIfIndex, HostAddress: s.HostAddress,
		HostTable: s.HostTable, InnerIfIndex: s.InnerIfIndex, TapIfIndex: s.TapIfIndex, TapMAC: s.TapMAC, NamespaceDevice: s.NamespaceDevice, NamespaceInode: s.NamespaceInode,
		HostPolicySHA256: s.HostPolicySHA256, NamespacePolicySHA256: s.NamespacePolicySHA256, ClaimSHA256: s.ClaimSHA256}
	return serviceinstall.ReleaseAbandonedStagedNetwork(ctx, staged, want)
}

// RuntimeCgroup observes one cgroup below the helper's unit cgroup: the
// directory's inode, the number of cgroup.procs lines and its child
// directories. Read-only.
func (linuxHost) RuntimeCgroup(_ context.Context, cgroup string) (CgroupState, error) {
	out := CgroupState{Path: cgroup, Children: []string{}}
	if !strings.HasPrefix(cgroup, "/system.slice/"+HelperUnit+"/") || filepath.Clean(cgroup) != cgroup {
		return out, errors.New("invalid runtime cgroup")
	}
	dir := "/sys/fs/cgroup" + cgroup
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err == unix.ENOENT {
		return out, nil
	} else if err != nil {
		return out, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return out, errors.New("runtime cgroup is not a directory")
	}
	out.Exists, out.Inode = true, st.Ino
	procs, err := os.ReadFile(dir + "/cgroup.procs")
	if err != nil {
		return out, err
	}
	for _, l := range strings.Split(strings.TrimSpace(string(procs)), "\n") {
		if l != "" {
			out.Procs++
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out, err
	}
	for _, e := range entries {
		if e.IsDir() {
			out.Children = append(out.Children, e.Name())
		}
	}
	return out, nil
}
