package installer

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Finding struct {
	Code   string `json:"code"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type ArtifactObservation struct {
	Kind      string `json:"kind"`
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}
type Snapshot struct {
	MachineIDHash string `json:"machine_id_hash"`
	OSID          string `json:"os_id"`
	OSVersion     string `json:"os_version"`
	Architecture  string `json:"architecture"`
	Kernel        string `json:"kernel"`
	DataDir       string `json:"data_dir"`
	Filesystem    string `json:"filesystem"`
	MountID       string `json:"mount_id"`
	DataDevice    uint64 `json:"data_device"`
	DataInode     uint64 `json:"data_inode"`
	// BootID and FilesystemUUID make the snapshot comparable across a reboot
	// (CompareDataIdentity). A snapshot written before they were recorded has
	// neither and compares as before.
	BootID               string                `json:"boot_id,omitempty"`
	FilesystemUUID       string                `json:"filesystem_uuid,omitempty"`
	MemoryTotalBytes     uint64                `json:"memory_total_bytes,omitempty"`
	MemoryAvailableBytes uint64                `json:"memory_available_bytes"`
	DiskAvailableBytes   uint64                `json:"disk_available_bytes"`
	CPUVirtualization    bool                  `json:"cpu_virtualization"`
	KVMAccessible        bool                  `json:"kvm_accessible"`
	CgroupControllers    []string              `json:"cgroup_controllers"`
	Systemd              bool                  `json:"systemd"`
	ClockSynchronized    bool                  `json:"clock_synchronized"`
	RebootRequired       bool                  `json:"reboot_required"`
	Artifacts            []ArtifactObservation `json:"artifacts"`
	Findings             []Finding             `json:"findings"`
	Status               string                `json:"status"`
	ObservedAt           time.Time             `json:"observed_at"`
}

func (s *Snapshot) add(code, status, detail string) {
	s.Findings = append(s.Findings, Finding{code, status, detail})
	if status == "Blocked" {
		s.Status = "Blocked"
	} else if status == "NeedsReboot" && s.Status != "Blocked" {
		s.Status = "NeedsReboot"
	}
}
func boundedRead(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("observation exceeds bound")
	}
	return b, nil
}
func parseOS(data []byte) (string, string, error) {
	values := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if key != "ID" && key != "VERSION_ID" {
			continue
		}
		if _, exists := values[key]; exists {
			return "", "", errors.New("duplicate OS field")
		}
		if strings.HasPrefix(value, "\"") {
			unquoted, err := strconv.Unquote(value)
			if err != nil {
				return "", "", err
			}
			value = unquoted
		}
		values[key] = value
	}
	if err := scanner.Err(); err != nil {
		return "", "", err
	}
	if values["ID"] == "" || values["VERSION_ID"] == "" {
		return "", "", errors.New("missing OS identity")
	}
	return values["ID"], values["VERSION_ID"], nil
}
func parseMemory(data []byte) (uint64, error) {
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	var value uint64
	found := false
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) > 0 && fields[0] == "MemAvailable:" {
			if found || len(fields) != 3 || fields[2] != "kB" {
				return 0, errors.New("invalid memory field")
			}
			n, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil || n > (^uint64(0))/1024 {
				return 0, errors.New("memory overflow")
			}
			value = n * 1024
			found = true
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	if !found {
		return 0, errors.New("MemAvailable missing")
	}
	return value, nil
}

// parseMemoryTotal reads stable host capacity, not current free/available memory.
// Invalid or unavailable capacity is represented as zero by the optional caller.
func parseMemoryTotal(data []byte) (uint64, error) {
	if len(data) > 65536 {
		return 0, errors.New("memory input exceeds bound")
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	var total uint64
	found := false
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || fields[0] != "MemTotal:" {
			continue
		}
		if found || len(fields) != 3 || fields[2] != "kB" {
			return 0, errors.New("invalid MemTotal field")
		}
		for _, c := range fields[1] {
			if c < '0' || c > '9' {
				return 0, errors.New("invalid MemTotal value")
			}
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || n == 0 || n > (^uint64(0))/1024 {
			return 0, errors.New("MemTotal overflow or zero")
		}
		total = n * 1024
		found = true
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	if !found {
		return 0, errors.New("MemTotal missing")
	}
	return total, nil
}
func unescapeMount(s string) (string, error) {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out.WriteByte(s[i])
			continue
		}
		if i+3 >= len(s) {
			return "", errors.New("invalid mount escape")
		}
		switch s[i+1 : i+4] {
		case "040":
			out.WriteByte(' ')
		case "011":
			out.WriteByte('\t')
		case "012":
			out.WriteByte('\n')
		case "134":
			out.WriteByte('\\')
		default:
			return "", errors.New("invalid mount escape")
		}
		i += 3
	}
	return out.String(), nil
}
func parseMount(data []byte, path string) (id, fs string, err error) {
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 4096), 65536)
	longest := -1
	for scanner.Scan() {
		line := scanner.Text()
		left, right, ok := strings.Cut(line, " - ")
		if !ok {
			return "", "", errors.New("malformed mountinfo")
		}
		// mountinfo uses ASCII spaces as separators. Unicode whitespace
		// in the mount root or mount point is part of the path.
		fields, tail := strings.Split(left, " "), strings.Split(right, " ")
		if len(fields) < 6 || len(tail) != 3 || slices.Contains(fields, "") || slices.Contains(tail, "") ||
			strings.ContainsAny(line, "\x00\t") {
			return "", "", errors.New("malformed mountinfo fields")
		}
		if mountID, err := strconv.ParseUint(fields[0], 10, 64); err != nil || mountID == 0 {
			return "", "", errors.New("invalid mount ID")
		}
		mount, e := unescapeMount(fields[4])
		if e != nil {
			return "", "", e
		}
		if !filepath.IsAbs(mount) {
			return "", "", errors.New("relative mount")
		}
		contains := mount == "/" || path == mount || strings.HasPrefix(path, mount+"/")
		if contains && len(mount) >= longest {
			if len(mount) == longest {
				return "", "", errors.New("ambiguous stacked mount")
			}
			longest = len(mount)
			id = fields[0]
			fs = tail[0]
		}
	}
	if e := scanner.Err(); e != nil {
		return "", "", e
	}
	if longest < 0 {
		return "", "", errors.New("mount not found")
	}
	return id, fs, nil
}

// safePath rejects symlinks in every component and non-owner writable parents.
// Artifact files and data directories must already exist; no discovery creates paths.
func safePath(path string, directory bool) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("path must be clean absolute non-root")
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	current := "/"
	var info os.FileInfo
	for i, part := range parts {
		current = filepath.Join(current, part)
		var err error
		info, err = os.Lstat(current)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("symlink path rejected")
		}
		if i < len(parts)-1 && !info.IsDir() {
			return nil, errors.New("non-directory path component")
		}
		if info.Mode().Perm()&0022 != 0 {
			return nil, errors.New("group/other writable path rejected")
		}
	}
	if directory && !info.IsDir() || !directory && !info.Mode().IsRegular() {
		return nil, errors.New("unexpected path type")
	}
	return info, nil
}
func hashArtifact(ctx context.Context, path string) (string, int64, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	before, err := safePath(path, false)
	if err != nil {
		return "", 0, err
	}
	if before.Size() < 1 || before.Size() > 512*1024*1024 {
		return "", 0, errors.New("artifact size outside 1..512 MiB")
	}
	f, err := openArtifact(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return "", 0, errors.New("artifact changed during open")
	}
	h := sha256.New()
	buffer := make([]byte, 65536)
	var total int64
	for {
		if err = ctx.Err(); err != nil {
			return "", 0, err
		}
		n, e := f.Read(buffer)
		if n > 0 {
			total += int64(n)
			if total > 512*1024*1024 {
				return "", 0, errors.New("artifact grew beyond bound")
			}
			h.Write(buffer[:n])
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", 0, e
		}
	}
	after, err := f.Stat()
	if err != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || total != before.Size() {
		return "", 0, errors.New("artifact changed during hash")
	}
	return hex.EncodeToString(h.Sum(nil)), total, nil
}

// The boot ID and data filesystem UUID readers; tests substitute them.
var (
	readBootID         = func() ([]byte, error) { return boundedRead("/proc/sys/kernel/random/boot_id", 64) }
	readFilesystemUUID = filesystemUUID
)

// Observe performs no provisioning or guest launch. A passed result is only an
// observed prerequisite snapshot, never proof that a host is safe or schedulable.
func Observe(ctx context.Context, c Config) (Snapshot, error) {
	s := Snapshot{Architecture: runtime.GOARCH, DataDir: c.DataDir, ObservedAt: time.Now().UTC(), Status: "PreflightPassed", Findings: []Finding{}, Artifacts: []ArtifactObservation{}}
	if _, err := normalize(c); err != nil {
		return s, err
	}
	if err := ctx.Err(); err != nil {
		return s, err
	}
	if runtime.GOOS != "linux" {
		s.add("os.unsupported", "Blocked", "Linux Ubuntu 24.04 is required")
		return s, nil
	}
	data, err := boundedRead("/etc/os-release", 65536)
	if err == nil {
		s.OSID, s.OSVersion, err = parseOS(data)
	}
	if err != nil || s.OSID != "ubuntu" || s.OSVersion != "24.04" {
		s.add("os.unsupported", "Blocked", "Ubuntu 24.04 could not be verified")
	}
	if s.Architecture != "amd64" && s.Architecture != "arm64" {
		s.add("architecture.unsupported", "Blocked", "Only amd64 and arm64 are supported")
	}
	data, err = boundedRead("/etc/machine-id", 128)
	machine := strings.TrimSpace(string(data))
	decoded, e := hex.DecodeString(machine)
	if err != nil || e != nil || len(decoded) != 16 {
		s.add("identity.unavailable", "Blocked", "Stable machine identity unavailable")
	} else {
		sum := sha256.Sum256([]byte(machine))
		s.MachineIDHash = hex.EncodeToString(sum[:])
	}
	data, err = readBootID()
	if boot := strings.TrimSpace(string(data)); err == nil && uuidPattern.MatchString(boot) {
		s.BootID = boot
	} else {
		s.add("identity.boot", "Blocked", "Boot identity unavailable")
	}
	data, err = boundedRead("/proc/sys/kernel/osrelease", 4096)
	if err != nil {
		s.add("kernel.unavailable", "Blocked", "Kernel release unavailable")
	} else {
		s.Kernel = strings.TrimSpace(string(data))
	}
	data, err = boundedRead("/proc/cpuinfo", 4*1024*1024)
	if err == nil {
		for _, word := range strings.Fields(string(data)) {
			if word == "vmx" || word == "svm" {
				s.CPUVirtualization = true
			}
		}
	}
	if s.Architecture == "amd64" && !s.CPUVirtualization {
		s.add("cpu.virtualization", "Blocked", "CPU virtualization flags unavailable")
	}
	s.KVMAccessible = probeKVM() == nil
	if !s.KVMAccessible {
		s.add("kvm.unavailable", "Blocked", "KVM character device cannot be opened for effective read/write access; no ioctl or VM qualification performed")
	}
	data, err = boundedRead("/sys/fs/cgroup/cgroup.controllers", 4096)
	if err == nil {
		s.CgroupControllers = strings.Fields(string(data))
		sort.Strings(s.CgroupControllers)
	}
	controllers := map[string]bool{}
	for _, v := range s.CgroupControllers {
		controllers[v] = true
	}
	if err != nil || !controllers["cpu"] || !controllers["memory"] || !controllers["pids"] || !cgroupV2() {
		s.add("cgroup.unsupported", "Blocked", "Unified cgroup v2 CPU, memory and pids controller availability required; runtime delegation is separately verified by the helper")
	}
	data, err = boundedRead("/proc/meminfo", 65536)
	if err == nil {
		s.MemoryTotalBytes, _ = parseMemoryTotal(data)
		s.MemoryAvailableBytes, err = parseMemory(data)
	}
	if err != nil || s.MemoryAvailableBytes < c.MinMemoryBytes {
		s.add("memory.insufficient", "Blocked", "Available memory below configured admission floor")
	}
	info, pathErr := safePath(c.DataDir, true)
	if pathErr != nil {
		s.add("storage.path", "Blocked", "Existing data directory must be a non-root safe directory without symlink or writable ancestor")
	} else {
		if dataBoundary(info, 0) != nil {
			s.add("storage.data_boundary", "Blocked", "Data directory must be owned by root with mode exactly 0700, so the node agent's state below it is not reachable by other accounts")
		}
		s.DataDevice, s.DataInode = identity(info)
		s.DiskAvailableBytes, s.Filesystem, err = storage(c.DataDir)
		if err != nil || s.Filesystem != "xfs" {
			s.add("storage.filesystem", "Blocked", "Existing writable XFS filesystem required; no format or mount attempted")
		}
		if err == nil && s.DiskAvailableBytes < c.MinDiskBytes {
			s.add("storage.capacity", "Blocked", "Available disk below configured admission floor")
		}
		data, err = boundedRead("/proc/self/mountinfo", 4*1024*1024)
		var mountFS string
		if err == nil {
			s.MountID, mountFS, err = parseMount(data, c.DataDir)
		}
		if err != nil || mountFS != s.Filesystem {
			s.add("storage.mount", "Blocked", "Unambiguous mount identity unavailable")
		}
		// The mount ID can change across a reboot; the superblock UUID
		// identifies the filesystem in every boot (CompareDataIdentity).
		if s.FilesystemUUID, err = readFilesystemUUID(c.DataDir, s.DataDevice, s.DataInode); err != nil {
			s.FilesystemUUID = ""
			s.add("storage.uuid", "Blocked", "XFS data filesystem UUID unavailable (XFS_IOC_FSGEOMETRY)")
		}
		s.add("storage.reflink_unverified", "Observed", "Read-only inspection does not prove reflink or full-copy behavior")
	}
	info, err = os.Stat("/run/systemd/system")
	s.Systemd = err == nil && info.IsDir()
	if !s.Systemd {
		s.add("systemd.unavailable", "Blocked", "Running systemd is required for future service installation")
	}
	_, err = os.Stat("/run/systemd/timesync/synchronized")
	s.ClockSynchronized = err == nil
	if !s.ClockSynchronized {
		s.add("clock.unverified", "Blocked", "systemd-timesyncd synchronization marker unavailable; alternate clock service requires explicit validation")
	}
	// Only a missing marker clears this gate. Other lookup failures
	// leave the reboot state unknown and must block installation.
	_, err = os.Lstat("/var/run/reboot-required")
	s.recordRebootMarker(err)

	if c.NodeConfigFile != "" {
		i, e := safePath(c.NodeConfigFile, false)
		if e != nil || i.Mode().Perm()&0077 != 0 {
			s.add("agent.config_path", "Blocked", "Node configuration must be an existing owner-only regular file; contents not inspected")
		}
	}
	for _, artifact := range c.Artifacts {
		actual, size, e := hashArtifact(ctx, artifact.Path)
		if e != nil {
			s.add("artifact."+artifact.Kind, "Blocked", "Pinned artifact cannot be safely hashed")
			continue
		}
		s.Artifacts = append(s.Artifacts, ArtifactObservation{artifact.Kind, artifact.Path, actual, size})
		if actual != artifact.SHA256 {
			s.add("artifact."+artifact.Kind, "Blocked", "Pinned artifact digest mismatch")
		}
	}
	if err := ctx.Err(); err != nil {
		return s, err
	}
	s.add("qualification.pending", "Observed", "No VM boot, isolation, network, installation or Ready-state qualification performed")
	return s, nil
}

// ValidateRuntimeWorkspace ties the runtime path to the freshly observed data
// mount. A nested mount or bind mount is not accepted merely for sharing st_dev.
func ValidateRuntimeWorkspace(s Snapshot, workspace string) error {
	if !filepath.IsAbs(workspace) || filepath.Clean(workspace) != workspace {
		return errors.New("invalid runtime workspace")
	}
	rel, e := filepath.Rel(s.DataDir, workspace)
	if e != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("runtime workspace must be below the qualified data directory")
	}
	info, e := safePath(workspace, true)
	if e != nil {
		return e
	}
	device, _ := identity(info)
	if device != s.DataDevice || s.Filesystem != "xfs" || s.MountID == "" {
		return errors.New("runtime workspace data device mismatch")
	}
	data, e := boundedRead("/proc/self/mountinfo", 4*1024*1024)
	if e != nil {
		return e
	}
	mount, fs, e := parseMount(data, workspace)
	if e != nil || mount != s.MountID || fs != "xfs" {
		return errors.New("runtime workspace must share qualified data mount")
	}
	_, fs, e = storage(workspace)
	if e != nil || fs != "xfs" {
		return errors.New("runtime workspace must be writable XFS")
	}
	return nil
}

// errDataBoundary refuses a data directory that is not the private boundary
// of the node agent's state.
var errDataBoundary = errors.New("data directory must be root-owned with mode 0700")

// dataBoundary reports whether info (from Lstat) is the private boundary
// below which the node agent keeps its state: a directory, not a symlink,
// owned by uid and with mode exactly 0700 (INS-42). The node unit omits
// RestrictSUIDSGID= (systemd's filter for it fails every openat2), so the
// node agent can leave a set-user-ID file (for its own UID/GID 61002) in its
// state directory. Only this boundary keeps other accounts from reaching such
// a file by path. The agent owns its state directory and can change that
// directory's mode, so preflight and service-plan enforce the boundary on
// DATA, which the agent cannot write.
func dataBoundary(info os.FileInfo, uid uint32) error {
	o, ok := owner(info)
	if !ok || o != uid || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 {
		return errDataBoundary
	}
	return nil
}

// PreflightPassed checks the summary against reboot and blocking evidence.
// Callers still validate host identity and the required observation fields.
func (s Snapshot) PreflightPassed() bool {
	return s.Status == "PreflightPassed" && !s.RebootRequired && !s.hasBlockingFinding()
}

func (s Snapshot) hasBlockingFinding() bool {
	for _, f := range s.Findings {
		// Only informational findings can accompany a pass. Neither
		// reboot marker finding is informational, even if mislabeled.
		if f.Status != "Observed" || f.Code == "kernel.reboot_required" || f.Code == "kernel.reboot_unverified" {
			return true
		}
	}
	return false
}

func (s *Snapshot) recordRebootMarker(err error) {
	s.RebootRequired = err == nil
	switch {
	case s.RebootRequired:
		s.add("kernel.reboot_required", "NeedsReboot", "Host reports a pending reboot; this tool never reboots")
	case !errors.Is(err, os.ErrNotExist):
		s.add("kernel.reboot_unverified", "Blocked", "Cannot determine whether the host requires a reboot")
	}
}
