//go:build linux

package m3teardown

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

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
	sysLoop := "/sys/block/" + filepath.Base(m5().LoopDevice)
	if v, err := os.ReadFile(sysLoop + "/loop/backing_file"); err == nil {
		s.LoopBacking = strings.TrimSpace(string(v))
	} else if !os.IsNotExist(err) {
		return s, err
	}
	if v, err := os.ReadFile(sysLoop + "/queue/discard_max_bytes"); err == nil {
		s.LoopDiscard = strings.TrimSpace(string(v))
	}
	// Every loop device backed by the image, from sysfs (what losetup -j
	// reports), including a device that still holds the unlinked file.
	names, err := readNames("/sys/block")
	if err != nil {
		return s, err
	}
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
	if len(s.Mounts) == 1 {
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
	if m5() == nil || !loopDevice.MatchString(m5().LoopDevice) {
		return errors.New("loop device outside teardown scope")
	}
	_, err := run(ctx, 60*time.Second, 64<<10, "/usr/sbin/losetup", "-d", m5().LoopDevice)
	return err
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
