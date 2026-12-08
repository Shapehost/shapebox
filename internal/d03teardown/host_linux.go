//go:build linux

package d03teardown

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/idleexit"
	"github.com/shapehost/shapebox/internal/legacylayout"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

type linuxHost struct{}

// NewHost returns the real lab host adapter.
func NewHost() (Host, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("root required")
	}
	// The product verifiers this adapter calls must still use the frozen
	// agents-cloud layout this tool was reviewed against.
	if err := legacylayout.Check(); err != nil {
		return nil, err
	}
	return linuxHost{}, nil
}

type limited struct {
	bytes.Buffer
	max int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.Len()+len(p) > l.max {
		return 0, errors.New("command output exceeds bound")
	}
	return l.Buffer.Write(p)
}

func run(ctx context.Context, timeout time.Duration, max int, bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=cat", "SYSTEMD_COLORS=0"}
	c.Dir = "/"
	c.WaitDelay = 2 * time.Second
	out := &limited{max: max}
	errOut := &limited{max: 64 << 10}
	c.Stdout, c.Stderr = out, errOut
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return nil, fmt.Errorf("%s %s failed: %v: %s", filepath.Base(bin), strings.Join(args, " "), err, msg)
	}
	return out.Bytes(), nil
}

func small(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if len(b) > 4096 {
		return "", errors.New("oversized kernel value")
	}
	return strings.TrimSpace(string(b)), nil
}

func (linuxHost) Identity(context.Context) (HostIdentity, error) {
	var id HostIdentity
	var err error
	if id.Hostname, err = os.Hostname(); err != nil {
		return id, err
	}
	if id.ProductUUID, err = small("/sys/class/dmi/id/product_uuid"); err != nil {
		return id, err
	}
	id.ProductUUID = strings.ToLower(id.ProductUUID)
	id.BootID, err = small("/proc/sys/kernel/random/boot_id")
	return id, err
}

var knownUnits = map[string]bool{NodeUnit: true, HelperUnit: true, NetworkUnit: true, RecoveryCPUnit: true, ObjectStoreUnit: true}

func (linuxHost) Unit(ctx context.Context, name string) (UnitState, error) {
	var s UnitState
	if !knownUnits[name] {
		return s, errors.New("unit outside teardown scope")
	}
	props := append(append([]string(nil), unitProps...), couplingProps...)
	b, err := run(ctx, 20*time.Second, 64<<10, "/usr/bin/systemctl", "show", name, "--no-pager", "--property="+strings.Join(props, ","))
	if err != nil {
		return s, err
	}
	return parseUnitShow(b, props)
}

func (linuxHost) Systemctl(ctx context.Context, action, unit string) error {
	switch {
	case action == "daemon-reload" && unit == "":
		_, err := run(ctx, 60*time.Second, 64<<10, "/usr/bin/systemctl", "daemon-reload")
		return err
	case action == "stop" && (unit == HelperUnit || unit == NetworkUnit):
	case action == "reset-failed" && unit == HelperUnit:
	default:
		return errors.New("systemctl action outside teardown scope")
	}
	_, err := run(ctx, 150*time.Second, 64<<10, "/usr/bin/systemctl", action, unit)
	return err
}

func (linuxHost) RunningServices(ctx context.Context) ([]string, error) {
	b, err := run(ctx, 20*time.Second, 1<<20, "/usr/bin/systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			out = append(out, f[0])
		}
	}
	sort.Strings(out)
	return out, nil
}

// ServiceExit reads, read-only, an unrelated service's properties and PID
// 1's journal records about it this boot (idleexit.Observe).
func (linuxHost) ServiceExit(ctx context.Context, name string) (idleexit.Observation, error) {
	return idleexit.Observe(name, func(bin string, args ...string) ([]byte, error) {
		return run(ctx, 20*time.Second, 4<<20, bin, args...)
	})
}

func (linuxHost) Self() int { return os.Getpid() }

func ids(line string) ([]uint32, error) {
	f := strings.Fields(line)
	if len(f) != 5 {
		return nil, errors.New("invalid id line")
	}
	out := make([]uint32, 4)
	for i := range out {
		v, err := strconv.ParseUint(f[i+1], 10, 32)
		if err != nil {
			return nil, err
		}
		out[i] = uint32(v)
	}
	return out, nil
}

func readProcess(pid int) (Process, error) {
	p := Process{PID: pid}
	base := "/proc/" + strconv.Itoa(pid)
	status, err := os.ReadFile(base + "/status")
	if err != nil {
		return p, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		switch {
		case strings.HasPrefix(line, "Uid:"):
			p.UIDs, err = ids(line)
		case strings.HasPrefix(line, "Gid:"):
			p.GIDs, err = ids(line)
		case strings.HasPrefix(line, "PPid:"):
			p.PPID, err = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PPid:")))
		}
		if err != nil {
			return p, err
		}
	}
	stat, err := os.ReadFile(base + "/stat")
	if err != nil {
		return p, err
	}
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return p, errors.New("invalid stat")
	}
	f := strings.Fields(string(stat[i+1:]))
	if len(f) < 20 {
		return p, errors.New("invalid stat")
	}
	if p.StartTicks, err = strconv.ParseUint(f[19], 10, 64); err != nil {
		return p, err
	}
	p.Exe, _ = os.Readlink(base + "/exe")
	if raw, err := os.ReadFile(base + "/cmdline"); err == nil && len(raw) > 0 {
		p.Cmdline = strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
	}
	if cg, err := os.ReadFile(base + "/cgroup"); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(cg)), "\n") {
			if strings.HasPrefix(line, "0::") {
				p.Cgroup = strings.TrimPrefix(line, "0::")
			}
		}
	}
	return p, nil
}

func (linuxHost) Processes() ([]Process, error) {
	names, err := readNames("/proc")
	if err != nil {
		return nil, err
	}
	var out []Process
	for _, n := range names {
		pid, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		if len(out) > 65536 {
			return nil, errors.New("process inventory exceeds bound")
		}
		p, err := readProcess(pid)
		if err != nil {
			if _, statErr := os.Stat("/proc/" + n); os.IsNotExist(statErr) {
				continue
			}
			return nil, fmt.Errorf("process %d unreadable: %w", pid, err)
		}
		out = append(out, p)
	}
	return out, nil
}

func (linuxHost) ExeSHA256(pid int) (string, error) {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, io.LimitReader(f, maxFileBytes)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (linuxHost) CgroupResidue(cgroup string) (bool, bool, error) {
	if !strings.HasPrefix(cgroup, "/") || filepath.Clean(cgroup) != cgroup || cgroup == "/" {
		return false, false, errors.New("invalid cgroup")
	}
	dir := "/sys/fs/cgroup" + cgroup
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return false, false, nil
	} else if err != nil {
		return false, false, err
	}
	procs, err := os.ReadFile(dir + "/cgroup.procs")
	if err != nil {
		return true, true, err
	}
	if strings.TrimSpace(string(procs)) != "" {
		return true, true, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true, true, err
	}
	for _, e := range entries {
		if e.IsDir() {
			return true, true, nil
		}
	}
	return true, false, nil
}

func (linuxHost) Netns() ([]string, error) {
	names, err := readNames("/run/netns")
	if os.IsNotExist(err) {
		return nil, nil
	}
	return names, err
}

func (linuxHost) Mounts() ([]string, error) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			return nil, errors.New("invalid mount inventory")
		}
		out = append(out, r.Replace(f[4]))
	}
	return out, nil
}

func (linuxHost) Firewall(ctx context.Context) (FirewallState, error) {
	var s FirewallState
	b, err := run(ctx, 20*time.Second, 4<<20, "/usr/sbin/nft", "list", "ruleset")
	if err != nil {
		return s, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) != "" {
			s.NftablesLines++
		}
	}
	count := func(bin string) (int, error) {
		if _, err := os.Stat(bin); os.IsNotExist(err) {
			return 0, nil
		}
		b, err := run(ctx, 20*time.Second, 4<<20, bin)
		if err != nil {
			return 0, err
		}
		n := 0
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "-A ") {
				n++
			}
		}
		return n, nil
	}
	if s.IPv4Rules, err = count("/usr/sbin/iptables-save"); err != nil {
		return s, err
	}
	s.IPv6Rules, err = count("/usr/sbin/ip6tables-save")
	return s, err
}

func snapshotJSON(v serviceinstall.ForwardingSnapshot, err error) (json.RawMessage, error) {
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func (linuxHost) ForwardingPrepared(ctx context.Context) error {
	return serviceinstall.VerifyIPv4ForwardingPrepared(ctx, NetworkConfig)
}
func (linuxHost) ForwardingRolledBack(ctx context.Context) (json.RawMessage, error) {
	return snapshotJSON(serviceinstall.VerifyIPv4ForwardingRolledBack(ctx, NetworkConfig))
}
func (linuxHost) ObserveForwarding(ctx context.Context) (json.RawMessage, error) {
	return snapshotJSON(serviceinstall.ObserveIPv4Forwarding(ctx))
}
func (linuxHost) RuntimeDrained(ctx context.Context) error {
	return serviceinstall.VerifyForwardingRuntimeDrained(ctx)
}

func (linuxHost) WorkspaceDrained(ctx context.Context) error {
	return serviceinstall.VerifyForwardingWorkspaceDrained(ctx)
}

func (linuxHost) NetworkRecover(ctx context.Context) ([]byte, error) {
	return run(ctx, 4*time.Minute, 64<<10, VMCTL, "node", "network-recover", "--config", NetworkConfig)
}

func (linuxHost) Account(ctx context.Context) (AccountState, error) {
	var a AccountState
	passwd, err := run(ctx, 20*time.Second, 4<<20, "/usr/bin/getent", "passwd")
	if err != nil {
		return a, err
	}
	group, err := run(ctx, 20*time.Second, 4<<20, "/usr/bin/getent", "group")
	if err != nil {
		return a, err
	}
	return parseAccount(string(passwd), string(group))
}

func (linuxHost) RemoveAccount(ctx context.Context, kind string) error {
	var err error
	switch kind {
	case "user":
		_, err = run(ctx, 60*time.Second, 64<<10, "/usr/sbin/userdel", ServiceName)
	case "group":
		_, err = run(ctx, 60*time.Second, 64<<10, "/usr/sbin/groupdel", ServiceName)
	default:
		err = errors.New("account action outside teardown scope")
	}
	return err
}
