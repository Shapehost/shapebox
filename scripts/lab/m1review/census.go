package m1review

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

var errCensus = errors.New("incomplete or inconsistent R2 process census")

// PersistentCensus reads the host's Linux procfs, or an equivalent snapshot.
// The caller must establish full PID and cgroup namespace visibility. This is
// an observation, not an atomic snapshot or proof of executable provenance.
// Discard the entire observation on any error, including a disappearing PID.
func PersistentCensus(proc fs.FS) ([]VMM, error) {
	if proc == nil {
		return nil, errCensus
	}
	entries, err := fs.ReadDir(proc, ".")
	if err != nil {
		return nil, errCensus
	}
	seen := make(map[int]bool)
	var persistent []VMM
	for _, entry := range entries {
		name := entry.Name()
		if strings.Trim(name, "0123456789") != "" {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid < 1 || pid >= 1<<22 || strconv.Itoa(pid) != name || !entry.IsDir() || seen[pid] {
			return nil, errCensus
		}
		seen[pid] = true
		vm, ok := readProcess(proc, name, pid)
		if !ok {
			return nil, errCensus
		}
		if vm.PID != 0 {
			persistent = append(persistent, vm)
		}
	}
	if !seen[1] {
		return nil, errCensus
	}
	slices.SortFunc(persistent, func(a, b VMM) int { return a.PID - b.PID })
	return persistent, nil
}

// procfs reports zero file sizes. Read one past the bound and require the
// kernel's line terminator. Do not copy raw process data into diagnostics.
func procLine(proc fs.FS, name string, limit int64) string {
	info, err := fs.Lstat(proc, name)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	f, err := proc.Open(name)
	if err != nil {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if f.Close() != nil || err != nil || int64(len(data)) > limit {
		return ""
	}
	line, ok := strings.CutSuffix(string(data), "\n")
	if !ok || strings.ContainsAny(line, "\r\n\x00") {
		return ""
	}
	return line
}

func readProcess(proc fs.FS, name string, pid int) (VMM, bool) {
	comm := procLine(proc, name+"/comm", 256)
	if strings.TrimSpace(comm) == "" {
		return VMM{}, false
	}
	vmm := comm == "firecracker" || comm == "jailer"
	var ticks uint64
	if vmm {
		ticks = vmmStart(proc, name, comm)
	}
	group, ok := strings.CutPrefix(procLine(proc, name+"/cgroup", 4096), "0::")
	if !ok || !path.IsAbs(group) || path.Clean(group) != group {
		return VMM{}, false
	}
	full := "/sys/fs/cgroup" + group
	leaf, delegated := strings.CutPrefix(full, hostruntime.DelegatedCgroupRoot+"/")
	if !vmm {
		// A renamed process inside a VM lane cannot be silently skipped.
		return VMM{}, (!delegated || leaf == "supervisor") && full != hostruntime.DelegatedCgroupRoot &&
			!strings.HasPrefix(comm, "firecracker") && !strings.HasPrefix(comm, "jailer")
	}
	lane, operation, _ := strings.Cut(leaf, "/")
	if pid == 1 || !delegated || !id32(operation) || ticks == 0 || vmmStart(proc, name, comm) != ticks {
		return VMM{}, false
	}
	switch lane {
	case "persistent":
		// exec preserves PID, start ticks and cgroup. A jailer still
		// preparing the VM cannot establish continuity of a running VMM.
		if comm != "firecracker" {
			return VMM{}, false
		}
		return VMM{PID: pid, StartTicks: ticks, Cgroup: full}, true
	case "smoke":
		return VMM{}, true
	default:
		return VMM{}, false
	}
}

func vmmStart(proc fs.FS, name, comm string) uint64 {
	// Linux 6.8 stat has 52 fields. Match PID and the exact parenthesized
	// comm, then index field 22 relative to the state at field 3.
	tail, ok := strings.CutPrefix(procLine(proc, name+"/stat", 4096), name+" ("+comm+") ")
	fields := strings.Split(tail, " ")
	if !ok || len(fields) != 50 || len(fields[0]) != 1 || !strings.Contains("RSD", fields[0]) {
		return 0
	}
	for _, field := range fields[1:] {
		digits := strings.TrimPrefix(field, "-")
		if digits == "" || strings.Trim(digits, "0123456789") != "" {
			return 0
		}
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || strconv.FormatUint(ticks, 10) != fields[19] {
		return 0
	}
	return ticks
}
