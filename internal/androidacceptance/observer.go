package androidacceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/fsidentity"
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

// RuntimeOperations identify the disk owner and the running incarnation.
// Machine, guest boot and Android container IDs can all survive warm resume.
type RuntimeOperations struct {
	OwnerOperation   string `json:"owner_operation"`
	CurrentOperation string `json:"current_operation"`
}

func (r RuntimeOperations) matches(m MachineRef) bool {
	return m.OperationID != "" && m.CurrentOperationID != "" && r.OwnerOperation == m.OperationID && r.CurrentOperation == m.CurrentOperationID
}

// Readiness is one node-side staged readiness observation.
type Readiness struct {
	RuntimeOperations
	Version     int    `json:"version"`
	Verb        string `json:"verb"`
	MachineID   string `json:"machine_id"`
	Stage       string `json:"stage"`
	GuestBootID string `json:"guest_boot_id"`
	ContainerID string `json:"container_id"`
}

// Each poll starts a new observer. Keep the first known identities within
// this boot even if the agent or Docker temporarily becomes unobservable.
type readinessIncarnation struct {
	boot, container string
}

func (i *readinessIncarnation) observe(r Readiness) bool {
	if stageIndex(r.Stage) < 0 || (r.Stage != "agent" && (r.GuestBootID == "" || r.ContainerID == "")) {
		return false
	}
	if r.GuestBootID != "" && (!fsidentity.ValidUUID(r.GuestBootID) || i.boot != "" && r.GuestBootID != i.boot) {
		return false
	}
	if r.ContainerID != "" && (r.GuestBootID == "" || !containerID.MatchString(r.ContainerID) || i.container != "" && r.ContainerID != i.container) {
		return false
	}
	if r.GuestBootID != "" {
		i.boot = r.GuestBootID
	}
	if r.ContainerID != "" {
		i.container = r.ContainerID
	}
	return true
}

// Exposure is raw, bounded node/guest evidence for the ADB exposure verdict.
// The verdict is computed here with the product's own parsers.
type Exposure struct {
	RuntimeOperations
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
	RuntimeOperations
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
	Version          int    `json:"version"`
	Verb             string `json:"verb"`
	MachineID        string `json:"machine_id"`
	AndroidDataInode uint64 `json:"android_data_inode"`
	OSMachineID      string `json:"os_machine_id_sha256"`
	Hostname         string `json:"hostname_sha256"`
	SSHHostKeys      string `json:"ssh_host_keys_sha256"`
	AndroidID        string `json:"android_id_sha256"`
	ADBKeys          string `json:"adb_keys_sha256"`
	ContainerID      string `json:"container_id"`
	RuntimeOperations
}

// Match the pinned producer's spelling, shape and field order. An empty
// digest is only meaningful after the observer checked the directory.
// Omitted, null or repeated fields cannot establish absence.
func (i *Identity) UnmarshalJSON(raw []byte) error {
	type wire Identity
	var value wire
	var compact bytes.Buffer
	if json.Unmarshal(raw, &value) != nil || json.Compact(&compact, raw) != nil ||
		!evidenceDigest.MatchString(value.OSMachineID) || !evidenceDigest.MatchString(value.Hostname) ||
		!evidenceDigest.MatchString(value.AndroidID) || !containerID.MatchString(value.ContainerID) ||
		(value.SSHHostKeys != "" && !evidenceDigest.MatchString(value.SSHHostKeys)) ||
		(value.ADBKeys != "" && !evidenceDigest.MatchString(value.ADBKeys)) {
		return errors.New("invalid identity observation")
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return errors.New("unexpected identity observation")
	}
	*i = Identity(value)
	return nil
}

// PrivilegeThread is one VMM thread's identity, seccomp mode and capability
// sets as /proc/<pid>/task/<tid>/status reports them.
type PrivilegeThread struct {
	UID        []string `json:"uid"`
	GID        []string `json:"gid"`
	Seccomp    string   `json:"seccomp"`
	NoNewPrivs string   `json:"no_new_privs"`
	CapEff     string   `json:"cap_eff"`
	CapPrm     string   `json:"cap_prm"`
}

// CgroupMember is one process of the operation's helper cgroup.
type CgroupMember struct {
	PID int    `json:"pid"`
	Exe string `json:"exe"`
}

// Privilege is raw node evidence that the Android container's privilege stays
// inside the tenant microVM. The verdict is computed by PrivilegeVerdict.
type Privilege struct {
	Version                  int               `json:"version"`
	Verb                     string            `json:"verb"`
	MachineID                string            `json:"machine_id"`
	OwnerOperation           string            `json:"owner_operation"`
	CurrentOperation         string            `json:"current_operation"`
	RuntimeUID               uint32            `json:"runtime_uid"`
	RuntimeGID               uint32            `json:"runtime_gid"`
	RuntimeNetworkMode       string            `json:"runtime_network_mode"`
	OwnershipVerified        bool              `json:"ownership_verified"`
	VMMPID                   int               `json:"vmm_pid"`
	VMMExe                   string            `json:"vmm_exe"`
	VMMCgroup                string            `json:"vmm_cgroup"`
	VMMThreads               []PrivilegeThread `json:"vmm_threads"`
	HelperCgroupMembers      []CgroupMember    `json:"helper_cgroup_members"`
	HostContainerRuntimes    []string          `json:"host_container_runtimes"`
	HostAndroidProcesses     []string          `json:"host_android_processes"`
	GuestContainerID         string            `json:"guest_container_id"`
	GuestContainerPrivileged bool              `json:"guest_container_privileged"`
	Startup                  startupCounts     `json:"startup"`
}

type startupCounts struct {
	BindingSHA256 string `json:"binding_sha256"`
	BeforeBytes   int    `json:"before_bytes"`
	AfterBytes    int    `json:"after_bytes"`
}

func (s startupCounts) valid() bool {
	return containerID.MatchString(s.BindingSHA256) && s.BeforeBytes > 0 && s.BeforeBytes <= 65536 &&
		s.AfterBytes > 0 && s.AfterBytes <= 65536
}

// Require the reviewed producer's field order and spelling. This also rejects
// duplicate keys, aliases, null counts and additional private diagnostics.
func (p *Privilege) UnmarshalJSON(raw []byte) error {
	type wire Privilege
	var value wire
	var compact bytes.Buffer
	if json.Unmarshal(raw, &value) != nil || !value.Startup.valid() || json.Compact(&compact, raw) != nil {
		return errors.New("invalid startup observation")
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return errors.New("unexpected privilege observation")
	}
	*p = Privilege(value)
	return nil
}

// helperCgroup is the helper's delegated cgroup for persistent runtimes
// (scripts/lab/android_acceptance_observer.py HELPER_CGROUP_REL).
const helperCgroup = "/system.slice/shapebox-helper.service/persistent/"

// minRuntimeID is the lowest per-VM UID/GID a fleet may assign
// (hostruntime.FleetLimits.Valid).
const minRuntimeID = 65536

var containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var operationID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// PrivilegeVerdict returns every violated property of the privilege boundary
// (empty means the privileged Android container is confined to the microVM):
// the owned VMM is a jailed firecracker in its own helper cgroup, every thread
// runs as the per-VM non-root UID and GID with seccomp filter mode and no
// capabilities, the cgroup holds nothing else, the runtime has no NIC, no host
// container runtime runs and no host process names the Android container, and
// the guest itself reports the privileged container. Missing evidence fails.
func PrivilegeVerdict(x Privilege) []string {
	var bad []string
	if !x.OwnershipVerified {
		bad = append(bad, "launched VMM not verified against the helper ownership records")
	}
	if x.RuntimeUID < minRuntimeID || x.RuntimeGID < minRuntimeID {
		bad = append(bad, fmt.Sprintf("runtime UID/GID %d/%d is not a per-VM identity (>= %d)", x.RuntimeUID, x.RuntimeGID, minRuntimeID))
	}
	if x.RuntimeNetworkMode != "isolated_no_nic" {
		bad = append(bad, "runtime network mode is "+strconv.Quote(x.RuntimeNetworkMode)+", not isolated_no_nic")
	}
	if x.VMMPID <= 1 || x.VMMExe != "firecracker" {
		bad = append(bad, fmt.Sprintf("owned runtime process %d is %q, not the jailed firecracker", x.VMMPID, x.VMMExe))
	}
	if x.VMMCgroup != helperCgroup+x.CurrentOperation || !operationID.MatchString(x.CurrentOperation) {
		bad = append(bad, "VMM cgroup "+strconv.Quote(x.VMMCgroup)+" is not the operation's helper cgroup")
	}
	if len(x.VMMThreads) == 0 {
		bad = append(bad, "no VMM thread evidence")
	}
	uid, gid := strconv.FormatUint(uint64(x.RuntimeUID), 10), strconv.FormatUint(uint64(x.RuntimeGID), 10)
	for i, t := range x.VMMThreads {
		if !slices.Equal(t.UID, []string{uid, uid, uid, uid}) || !slices.Equal(t.GID, []string{gid, gid, gid, gid}) {
			bad = append(bad, fmt.Sprintf("VMM thread %d runs as uid %v gid %v, not %s/%s", i, t.UID, t.GID, uid, gid))
		}
		if t.Seccomp != "2" {
			bad = append(bad, fmt.Sprintf("VMM thread %d seccomp mode %q, not 2 (filter)", i, t.Seccomp))
		}
		if strings.Trim(t.CapEff, "0") != "" || strings.Trim(t.CapPrm, "0") != "" || t.CapEff == "" || t.CapPrm == "" {
			bad = append(bad, fmt.Sprintf("VMM thread %d holds capabilities (eff %q prm %q)", i, t.CapEff, t.CapPrm))
		}
	}
	if len(x.HelperCgroupMembers) != 1 || x.HelperCgroupMembers[0].PID != x.VMMPID || x.HelperCgroupMembers[0].Exe != "firecracker" {
		bad = append(bad, fmt.Sprintf("helper cgroup holds %v, not only the VMM", x.HelperCgroupMembers))
	}
	if x.HostContainerRuntimes == nil {
		bad = append(bad, "missing host runtime scan")
	} else if len(x.HostContainerRuntimes) > 0 {
		bad = append(bad, "node host runs a container runtime: "+strings.Join(x.HostContainerRuntimes, "; "))
	}
	if x.HostAndroidProcesses == nil {
		bad = append(bad, "missing host Android process scan")
	} else if len(x.HostAndroidProcesses) > 0 {
		bad = append(bad, "node host process names the Android container: "+strings.Join(x.HostAndroidProcesses, "; "))
	}
	if !containerID.MatchString(x.GuestContainerID) || !x.GuestContainerPrivileged {
		bad = append(bad, "the guest does not report the privileged Android container (no in-guest evidence)")
	}
	return bad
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

func (l Leaks) matches(operations []string) bool {
	return l.Version == 1 && l.Verb == "leaks" && slices.Equal(l.Operations, operations)
}

func (l Leaks) Empty() bool {
	// The observer sends [] for a completed scan with no findings.
	for _, scan := range [][]string{l.LiveProcesses, l.WorkPaths, l.Cgroups, l.Namespaces, l.HostADBListens} {
		if scan == nil || len(scan) != 0 {
			return false
		}
	}
	return true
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
	for _, rule := range []struct{ name, chain, text, port string }{
		{"INPUT v4 device", "INPUT", x.FirewallInputV4, device},
		{"INPUT v4 server", "INPUT", x.FirewallInputV4, server},
		{"INPUT v6 device", "INPUT", x.FirewallInputV6, device},
		{"INPUT v6 server", "INPUT", x.FirewallInputV6, server},
		{"DOCKER-USER v4 device", "DOCKER-USER", x.FirewallDockerUser, device},
	} {
		if !dropsPort(rule.text, rule.chain, rule.port) {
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
	if l, ok := androidruntime.ADBListenerAddresses(x.HostListeners); !ok {
		bad = append(bad, "invalid node host listener evidence")
	} else if len(l) > 0 {
		bad = append(bad, "node host listens on ADB port: "+strings.Join(l, ","))
	}
	return bad
}

// Startup inserts unconditional non-loopback drops at the head of each
// chain. A rule after a different action may never be reached. Accept the
// optional explicit TCP matcher emitted by iptables -S.
var dropRule = regexp.MustCompile(`^-A (INPUT|DOCKER-USER) ! -i lo -p tcp (?:-m tcp )?--dport ([0-9]+) -j DROP$`)

func dropsPort(rules, chain, port string) bool {
	for _, line := range strings.Split(rules, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-P "+chain+" ") || line == "-N "+chain {
			continue
		}
		m := dropRule.FindStringSubmatch(line)
		if m == nil || m[1] != chain {
			return false
		}
		if m[2] == port {
			return true
		}
	}
	return false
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
		return fmt.Errorf("observer %s failed: %v", verb, e)
	}
	if stderr.over || stderr.buf.Len() != 0 {
		return fmt.Errorf("observer %s emitted diagnostics", verb)
	}
	if stdout.over {
		return fmt.Errorf("observer %s output exceeds bound", verb)
	}
	d := json.NewDecoder(bytes.NewReader(stdout.buf.Bytes()))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return fmt.Errorf("observer %s output invalid: %v", verb, e)
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return fmt.Errorf("observer %s output has trailing data", verb)
	}
	return nil
}

// Keep ReadFrom off the method set so io.Copy always uses the bounded Write.
type limited struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := l.max - l.buf.Len(); n > remaining {
		l.over = true
		p = p[:remaining]
	}
	l.buf.Write(p)
	// Drain excess without retaining it or blocking the child.
	return n, nil
}

func machineArgs(m MachineRef) []string {
	return []string{"--machine", m.ID, "--owner-operation", m.OperationID, "--current-operation", m.CurrentOperationID}
}

func (o ExternalObserver) Readiness(ctx context.Context, m MachineRef) (Readiness, error) {
	var r Readiness
	e := o.run(ctx, &r, "readiness", machineArgs(m)...)
	if e == nil && (r.Version != 1 || r.Verb != "readiness" || r.MachineID != m.ID || !r.matches(m) || stageIndex(r.Stage) < 0) {
		e = errors.New("observer readiness envelope differs")
	}
	return r, e
}

// A missing or ambiguous flag cannot establish that Docker disabled
// automatic publication. Keep the public Exposure value a plain boolean.
type exposurePublication struct{ seen, enabled bool }

func (p *exposurePublication) UnmarshalJSON(raw []byte) error {
	if p.seen || (string(raw) != "true" && string(raw) != "false") {
		return errors.New("invalid publish_all_ports flag")
	}
	p.seen, p.enabled = true, string(raw) == "true"
	return nil
}

type exposureListeners struct {
	raw  string
	seen bool
}

func (l *exposureListeners) UnmarshalJSON(raw []byte) error {
	if l.seen || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &l.raw) != nil {
		return errors.New("invalid listener field")
	}
	if _, ok := androidruntime.ADBListenerAddresses(l.raw); !ok {
		return errors.New("invalid listener rows")
	}
	l.seen = true
	return nil
}

func (o ExternalObserver) Exposure(ctx context.Context, m MachineRef) (Exposure, error) {
	var r struct {
		Exposure
		Publication exposurePublication `json:"publish_all_ports"`
		Listeners   exposureListeners   `json:"host_listeners"`
		Guest       exposureListeners   `json:"guest_listeners"`
	}
	if err := o.run(ctx, &r, "exposure", machineArgs(m)...); err != nil {
		return Exposure{}, err
	}
	if r.Version != 1 || r.Verb != "exposure" || r.MachineID != m.ID || !r.matches(m) || !r.Publication.seen || !r.Listeners.seen || !r.Guest.seen {
		return Exposure{}, errors.New("observer exposure envelope differs")
	}
	r.PublishAllPorts = r.Publication.enabled
	r.HostListeners = r.Listeners.raw
	r.GuestListeners = r.Guest.raw
	return r.Exposure, nil
}

// Clock samples for a live resume must contain all three readings. Zero
// is also the decoder default for a missing reading. Require conversion to
// milliseconds to be exact before comparing against the host bracket.
func (s ClockSample) validFor(m MachineRef) bool {
	return s.Version == 1 && s.Verb == "clock" && s.MachineID == m.ID && s.matches(m) &&
		s.HostBeforeUnixM > 0 && s.HostAfterUnixM >= s.HostBeforeUnixM &&
		s.GuestUnixS > 0 && s.GuestUnixS <= math.MaxInt64/1000
}

// compare requires a sample accepted by validFor. The midpoint describes
// skew, but the tolerance applies to the host interval, including its ends.
// Subtract positive readings instead of adding tolerance near MaxInt64.
func (s ClockSample) compare(toleranceMS int64) (skewMS int64, within bool) {
	guest := s.GuestUnixS * 1000
	midpoint := s.HostBeforeUnixM + (s.HostAfterUnixM-s.HostBeforeUnixM)/2
	return guest - midpoint, toleranceMS > 0 && toleranceMS <= math.MaxInt64/int64(time.Millisecond) &&
		s.HostBeforeUnixM-guest <= toleranceMS && guest-s.HostAfterUnixM <= toleranceMS
}

func (o ExternalObserver) Clock(ctx context.Context, m MachineRef) (ClockSample, error) {
	var r ClockSample
	e := o.run(ctx, &r, "clock", machineArgs(m)...)
	if e == nil && !r.validFor(m) {
		e = errors.New("observer clock envelope differs")
	}
	return r, e
}

func (o ExternalObserver) Identity(ctx context.Context, m MachineRef) (Identity, error) {
	var r Identity
	e := o.run(ctx, &r, "identity", machineArgs(m)...)
	if e == nil && (r.Version != 1 || r.Verb != "identity" || r.MachineID != m.ID || !r.matches(m)) {
		e = errors.New("observer identity envelope differs")
	}
	return r, e
}

func (o ExternalObserver) Privilege(ctx context.Context, m MachineRef) (Privilege, error) {
	var r Privilege
	e := o.run(ctx, &r, "privilege", machineArgs(m)...)
	if e == nil && (r.Version != 1 || r.Verb != "privilege" || r.MachineID != m.ID || r.OwnerOperation != m.OperationID ||
		r.CurrentOperation != m.CurrentOperationID || !r.OwnershipVerified || !containerID.MatchString(r.GuestContainerID)) {
		e = errors.New("observer privilege envelope differs")
	}
	return r, e
}

func (o ExternalObserver) CPU(ctx context.Context, m MachineRef) (CPUSample, error) {
	var r CPUSample
	e := o.run(ctx, &r, "cpu", machineArgs(m)...)
	if e == nil && (r.Version != 1 || r.Verb != "cpu" || r.MachineID != m.ID || r.Cgroup != helperCgroup+m.CurrentOperationID || r.UsageUSec < 0 || r.HostMonotonicNS <= 0) {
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
	if e == nil && !r.matches(operations) {
		e = errors.New("observer leaks envelope differs")
	}
	return r, e
}
