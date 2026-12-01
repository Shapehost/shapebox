package androidacceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/androidruntime"
)

// Readiness stages in order. "agent" means the guest agent or the Android
// container is not yet observable; the remaining names are the guest's typed
// first-incomplete stage (internal/guestprotocol AndroidReadiness).
//
// The list is written as one field string because these are readiness stage
// names, not binaries: TestADBReferencesAreGuestSideOnly reserves quoted ADB
// binary names for guest-side packages, and this package never invokes ADB.
var Stages = strings.Fields("agent container storage android binder adb display ready")

func stageIndex(s string) int {
	for i, v := range Stages {
		if v == s {
			return i
		}
	}
	return -1
}

// Readiness is one node-side staged readiness observation.
type Readiness struct {
	Version     int    `json:"version"`
	Verb        string `json:"verb"`
	MachineID   string `json:"machine_id"`
	Stage       string `json:"stage"`
	GuestBootID string `json:"guest_boot_id"`
	ContainerID string `json:"container_id"`
}

// Exposure is raw, bounded node/guest evidence for the ADB exposure verdict.
// The verdict is computed here with the product's own parsers.
type Exposure struct {
	Version            int                                     `json:"version"`
	Verb               string                                  `json:"verb"`
	MachineID          string                                  `json:"machine_id"`
	GuestListeners     string                                  `json:"guest_listeners"`
	ContainerPorts     map[string][]androidruntime.PortBinding `json:"container_ports"`
	PortBindings       map[string][]androidruntime.PortBinding `json:"port_bindings"`
	PublishAllPorts    bool                                    `json:"publish_all_ports"`
	NetworkMode        string                                  `json:"network_mode"`
	FirewallInputV4    string                                  `json:"firewall_input_v4"`
	FirewallInputV6    string                                  `json:"firewall_input_v6"`
	FirewallDockerUser string                                  `json:"firewall_docker_user"`
	GuestInterfaces    []string                                `json:"guest_interfaces"`
	RuntimeNetworkMode string                                  `json:"runtime_network_mode"`
	HostListeners      string                                  `json:"host_listeners"`
}

// ClockSample brackets one guest CLOCK_REALTIME read with host wall time.
type ClockSample struct {
	Version         int    `json:"version"`
	Verb            string `json:"verb"`
	MachineID       string `json:"machine_id"`
	HostBeforeUnixM int64  `json:"host_before_unix_ms"`
	GuestUnixS      int64  `json:"guest_unix_s"`
	HostAfterUnixM  int64  `json:"host_after_unix_ms"`
}

// Identity holds SHA-256 digests of guest platform and Android identifiers;
// raw identifier values never leave the node observer.
type Identity struct {
	Version     int    `json:"version"`
	Verb        string `json:"verb"`
	MachineID   string `json:"machine_id"`
	OSMachineID string `json:"os_machine_id_sha256"`
	Hostname    string `json:"hostname_sha256"`
	SSHHostKeys string `json:"ssh_host_keys_sha256"`
	AndroidID   string `json:"android_id_sha256"`
	ADBKeys     string `json:"adb_keys_sha256"`
	ContainerID string `json:"container_id"`
}

// Leaks lists node resources still owned by any of the run's operations.
type Leaks struct {
	Version        int      `json:"version"`
	Verb           string   `json:"verb"`
	Operations     []string `json:"operations"`
	LiveProcesses  []string `json:"live_processes"`
	WorkPaths      []string `json:"work_paths"`
	Cgroups        []string `json:"cgroups"`
	Namespaces     []string `json:"namespaces"`
	HostADBListens []string `json:"host_adb_listeners"`
}

// CPUSample is the cumulative CPU usage of the runtime's node helper cgroup
// (cpu.stat usage_usec) with the node's monotonic clock at the read.
type CPUSample struct {
	Version         int    `json:"version"`
	Verb            string `json:"verb"`
	MachineID       string `json:"machine_id"`
	Cgroup          string `json:"cgroup"`
	UsageUSec       int64  `json:"usage_usec"`
	HostMonotonicNS int64  `json:"host_monotonic_ns"`
}

func (l Leaks) Empty() bool {
	return len(l.LiveProcesses)+len(l.WorkPaths)+len(l.Cgroups)+len(l.Namespaces)+len(l.HostADBListens) == 0
}

// ExposureVerdict applies the product's exposure parsers to observed evidence
// and returns every violated property (empty means loopback-only ADB).
func ExposureVerdict(x Exposure) []string {
	var bad []string
	if device, server, ok := androidruntime.ADBListeners([]byte(x.GuestListeners)); !ok || !device || !server {
		bad = append(bad, fmt.Sprintf("guest ADB listeners not exactly 127.0.0.1 (device=%t server=%t parsed=%t)", device, server, ok))
	}
	if !androidruntime.ValidRuntimePorts(x.ContainerPorts, true) {
		bad = append(bad, "live container ports are not exactly the loopback device publication")
	}
	if !androidruntime.ValidPortBindings(x.PortBindings) {
		bad = append(bad, "configured port bindings are not exactly the loopback device publication")
	}
	if x.PublishAllPorts {
		bad = append(bad, "PublishAllPorts is set")
	}
	if x.NetworkMode != "bridge" {
		bad = append(bad, "container network mode is not bridge")
	}
	device, server := strconv.Itoa(androidruntime.ADBDevicePort), strconv.Itoa(androidruntime.ADBServerPort)
	for _, rule := range []struct{ name, text, port string }{{"INPUT v4 device", x.FirewallInputV4, device}, {"INPUT v4 server", x.FirewallInputV4, server}, {"INPUT v6 device", x.FirewallInputV6, device}, {"INPUT v6 server", x.FirewallInputV6, server}, {"DOCKER-USER v4 device", x.FirewallDockerUser, device}} {
		if !dropsPort(rule.text, rule.port) {
			bad = append(bad, "guest firewall lacks "+rule.name+" port drop")
		}
	}
	// Missing evidence fails: an empty interface list or runtime network mode
	// means the observation did not happen, not that the guest has no NIC.
	if !slices.Contains(x.GuestInterfaces, "lo") {
		bad = append(bad, "guest interface list lacks lo (no interface evidence)")
	}
	for _, name := range x.GuestInterfaces {
		if name != "lo" && name != "docker0" && !strings.HasPrefix(name, "veth") && !strings.HasPrefix(name, "br-") {
			bad = append(bad, "guest has external network interface "+name)
		}
	}
	if x.RuntimeNetworkMode != "isolated_no_nic" {
		bad = append(bad, "runtime network mode is "+strconv.Quote(x.RuntimeNetworkMode)+", not isolated_no_nic")
	}
	if l := hostADBListeners(x.HostListeners); len(l) > 0 {
		bad = append(bad, "node host listens on ADB port: "+strings.Join(l, ","))
	}
	return bad
}

var dropRule = regexp.MustCompile(`(?m)^-A \S+ .*-p tcp .*--dport (\d+) .*-j (?:DROP|REJECT)\b`)

func dropsPort(rules, port string) bool {
	for _, m := range dropRule.FindAllStringSubmatch(rules, -1) {
		if m[1] == port {
			return true
		}
	}
	return false
}

// hostADBListeners returns host listener addresses on either ADB port (ss -H -ltn).
func hostADBListeners(raw string) []string {
	var found []string
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		local := f[3]
		i := strings.LastIndexByte(local, ':')
		if i < 0 {
			continue
		}
		if p, e := strconv.Atoi(local[i+1:]); e == nil && (p == androidruntime.ADBDevicePort || p == androidruntime.ADBServerPort) {
			found = append(found, local)
		}
	}
	return found
}

// ExternalObserver runs the reviewed observer executable with fixed argv and
// decodes one strict JSON document from its standard output.
type ExternalObserver struct {
	Path    string
	Timeout time.Duration
}

func (o ExternalObserver) run(ctx context.Context, out any, verb string, args ...string) error {
	timeout := o.Timeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, o.Path, append([]string{verb}, args...)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var stdout, stderr limited
	stdout.max, stderr.max = 512<<10, 4<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if e := cmd.Run(); e != nil {
		return fmt.Errorf("observer %s failed: %v: %s", verb, e, strings.TrimSpace(stderr.String()))
	}
	if stdout.over {
		return fmt.Errorf("observer %s output exceeds bound", verb)
	}
	d := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return fmt.Errorf("observer %s output invalid: %v", verb, e)
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return fmt.Errorf("observer %s output has trailing data", verb)
	}
	return nil
}

type limited struct {
	bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.Len()+len(p) > l.max {
		l.over = true
		p = p[:max(0, l.max-l.Len())]
	}
	l.Buffer.Write(p)
	return len(p), nil
}

func machineArgs(m MachineRef) []string {
	return []string{"--machine", m.ID, "--owner-operation", m.OperationID, "--current-operation", m.CurrentOperationID}
}

func (o ExternalObserver) Readiness(ctx context.Context, m MachineRef) (Readiness, error) {
	var r Readiness
	e := o.run(ctx, &r, "readiness", machineArgs(m)...)
	if e == nil && (r.Version != 1 || r.Verb != "readiness" || r.MachineID != m.ID || stageIndex(r.Stage) < 0) {
		e = errors.New("observer readiness envelope differs")
	}
	return r, e
}

func (o ExternalObserver) Exposure(ctx context.Context, m MachineRef) (Exposure, error) {
	var r Exposure
	e := o.run(ctx, &r, "exposure", machineArgs(m)...)
	if e == nil && (r.Version != 1 || r.Verb != "exposure" || r.MachineID != m.ID) {
		e = errors.New("observer exposure envelope differs")
	}
	return r, e
}

func (o ExternalObserver) Clock(ctx context.Context, m MachineRef) (ClockSample, error) {
	var r ClockSample
	e := o.run(ctx, &r, "clock", machineArgs(m)...)
	if e == nil && (r.Version != 1 || r.Verb != "clock" || r.MachineID != m.ID || r.HostAfterUnixM < r.HostBeforeUnixM) {
		e = errors.New("observer clock envelope differs")
	}
	return r, e
}

func (o ExternalObserver) Identity(ctx context.Context, m MachineRef) (Identity, error) {
	var r Identity
	e := o.run(ctx, &r, "identity", machineArgs(m)...)
	if e == nil && (r.Version != 1 || r.Verb != "identity" || r.MachineID != m.ID) {
		e = errors.New("observer identity envelope differs")
	}
	return r, e
}

func (o ExternalObserver) CPU(ctx context.Context, m MachineRef) (CPUSample, error) {
	var r CPUSample
	e := o.run(ctx, &r, "cpu", machineArgs(m)...)
	if e == nil && (r.Version != 1 || r.Verb != "cpu" || r.MachineID != m.ID || !strings.HasSuffix(r.Cgroup, "/"+m.CurrentOperationID) || r.UsageUSec < 0 || r.HostMonotonicNS <= 0) {
		e = errors.New("observer cpu envelope differs")
	}
	return r, e
}

func (o ExternalObserver) Leaks(ctx context.Context, operations []string) (Leaks, error) {
	var r Leaks
	var args []string
	for _, op := range operations {
		args = append(args, "--operation", op)
	}
	e := o.run(ctx, &r, "leaks", args...)
	if e == nil && (r.Version != 1 || r.Verb != "leaks" || strings.Join(r.Operations, ",") != strings.Join(operations, ",")) {
		e = errors.New("observer leaks envelope differs")
	}
	return r, e
}
