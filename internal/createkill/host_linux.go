//go:build linux

package createkill

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/hostpath"
)

// SystemctlBinary is the only systemd surface: `systemctl show`.
const SystemctlBinary = "/usr/bin/systemctl"

// ShowProperties are the unit properties the trigger reads.
var ShowProperties = []string{"MainPID", "ExecMainPID", "ExecMainCode", "ExecMainStatus", "ActiveState", "SubState", "NRestarts", "ActiveEnterTimestampMonotonic", "ControlGroup"}

// LinuxHost is the production Host and Observer, rooted at "/".
type LinuxHost struct {
	RootFS
	// MetricsURL is the CP's loopback metrics endpoint for Absence; empty
	// makes Metrics fail.
	MetricsURL string
}

// NewLinuxHost binds the payload to the real host.
func NewLinuxHost(metrics string) *LinuxHost {
	return &LinuxHost{RootFS: RootFS{Root: "/"}, MetricsURL: metrics}
}

func (*LinuxHost) Euid() int { return os.Geteuid() }

func (h *LinuxHost) Identity() (Identity, error) {
	read := func(p string) (string, error) {
		b, e := h.ReadFile(p, 256)
		return strings.ToLower(strings.TrimSpace(string(b))), e
	}
	var id Identity
	var e error
	if id.MachineID, e = read("/etc/machine-id"); e != nil {
		return id, e
	}
	if id.ProductUUID, e = read("/sys/devices/virtual/dmi/id/product_uuid"); e != nil {
		return id, e
	}
	id.BootID, e = read("/proc/sys/kernel/random/boot_id")
	return id, e
}

func runFixed(argv ...string) ([]byte, error) {
	switch argv[0] {
	case SystemctlBinary, IPBinary, NFTBinary:
	default:
		return nil, errors.New("binary not allowed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, argv[0], argv[1:]...)
	c.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin"}
	var out bytes.Buffer
	c.Stdout = &out
	c.Stderr = io.Discard
	if e := c.Run(); e != nil {
		return nil, e
	}
	if out.Len() > 1<<22 {
		return nil, errors.New("output exceeds bound")
	}
	return out.Bytes(), nil
}

// Run executes one fixed read-only listing.
func (*LinuxHost) Run(argv ...string) ([]byte, error) {
	if !readOnlyArgv(argv) {
		return nil, errors.New("command not in the read set")
	}
	return runFixed(argv...)
}

// readOnlyArgv is the closed list of listings Absence may run.
func readOnlyArgv(a []string) bool {
	j := strings.Join(a, " ")
	switch {
	case j == NFTBinary+" -j list tables":
		return true
	case len(a) == 6 && a[0] == IPBinary && a[1] == "-n" && strings.HasPrefix(a[2], "ac-persistent-") && hostpath.ID(strings.TrimPrefix(a[2], "ac-persistent-")) == nil && strings.Join(a[3:], " ") == "-j link show":
		return true
	case len(a) == 8 && a[0] == IPBinary && a[1] == "netns" && a[2] == "exec" && strings.HasPrefix(a[3], "ac-persistent-") && hostpath.ID(strings.TrimPrefix(a[3], "ac-persistent-")) == nil && strings.Join(a[4:], " ") == NFTBinary+" -j list tables":
		return true
	}
	return false
}

func (*LinuxHost) Show(unit string) (map[string]string, error) {
	if unit != HelperUnit && unit != NodeUnit {
		return nil, errors.New("unit not allowed")
	}
	raw, e := runFixed(SystemctlBinary, "show", unit, "--no-pager", "--property="+strings.Join(ShowProperties, ","))
	if e != nil {
		return nil, e
	}
	return ParseShow(raw), nil
}

// ParseShow parses `systemctl show` key=value lines.
func ParseShow(raw []byte) map[string]string {
	out := map[string]string{}
	s := bufio.NewScanner(bytes.NewReader(raw))
	for s.Scan() {
		if k, v, ok := strings.Cut(s.Text(), "="); ok {
			out[k] = v
		}
	}
	return out
}

func (h *LinuxHost) ProcCgroup(pid int) (string, error) {
	p, e := hostpath.Join("/proc", strconv.Itoa(pid), "cgroup")
	if e != nil {
		return "", e
	}
	b, e := h.ReadFile(p, 4096)
	if e != nil {
		return "", e
	}
	line := strings.TrimSpace(string(b))
	if !strings.HasPrefix(line, "0::") || strings.Contains(line, "\n") {
		return "", errors.New("not a cgroup v2 process")
	}
	return strings.TrimPrefix(line, "0::"), nil
}

// Kill pins pid with a pidfd, verifies, then signals through the pidfd.
func (*LinuxHost) Kill(pid int, verify func() error) error {
	fd, e := unix.PidfdOpen(pid, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	if e = verify(); e != nil {
		return e
	}
	return unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
}

func (*LinuxHost) Now() time.Duration {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return time.Duration(ts.Nano())
}

func (*LinuxHost) Sleep(d time.Duration) { time.Sleep(d) }

// Metrics GETs the CP's metrics text from a loopback literal address.
func (h *LinuxHost) Metrics() (string, error) {
	if e := ValidMetricsURL(h.MetricsURL); e != nil {
		return "", e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	q, e := http.NewRequestWithContext(ctx, http.MethodGet, h.MetricsURL, nil)
	if e != nil {
		return "", e
	}
	r, e := (&http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(q)
	if e != nil {
		return "", e
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return "", errors.New("metrics status")
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 1<<22))
	return string(b), e
}

// ValidMetricsURL accepts only http://127.0.0.1:<port>/metrics.
func ValidMetricsURL(s string) error {
	u, e := url.Parse(s)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Path != "/metrics" || u.RawQuery != "" || u.User != nil || u.Fragment != "" {
		return errors.New("metrics url must be http://127.0.0.1:<port>/metrics")
	}
	return nil
}
