package serviceinstall

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
)

const nodeMemoryCgroup = "/system.slice/shapebox-node.service"
const helperMemoryCgroup = "/system.slice/shapebox-helper.service"

func boundedMemoryRead(path string) ([]byte, error) {
	f, e := readRegular(path, 65536)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil {
		return nil, e
	}
	if len(b) > 65536 {
		return nil, errors.New("oversized memory observation")
	}
	return b, nil
}
func memoryProperties(b []byte) (map[string]string, error) {
	if len(b) > 4096 {
		return nil, errors.New("oversized memory properties")
	}
	m := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("invalid memory properties")
		}
		if _, ok = m[k]; ok {
			return nil, errors.New("duplicate memory properties")
		}
		switch k {
		case "MainPID", "ControlGroup", "MemoryMax", "MemorySwapMax":
		default:
			return nil, errors.New("unknown memory property")
		}
		m[k] = v
	}
	if len(m) != 4 {
		return nil, errors.New("missing memory properties")
	}
	return m, nil
}
func verifyMemoryValues(b []byte, pid int, limit uint64, read func(string) ([]byte, error)) error {
	m, e := memoryProperties(b)
	if e != nil {
		return e
	}
	if m["MainPID"] != strconv.Itoa(pid) || pid <= 0 || m["ControlGroup"] != nodeMemoryCgroup || m["MemoryMax"] != strconv.FormatUint(limit, 10) || m["MemorySwapMax"] != "0" {
		return errors.New("node unit memory policy mismatch")
	}
	for path, want := range map[string]string{
		"/sys/fs/cgroup" + nodeMemoryCgroup + "/memory.max":      strconv.FormatUint(limit, 10),
		"/sys/fs/cgroup" + nodeMemoryCgroup + "/memory.swap.max": "0",
		"/proc/" + strconv.Itoa(pid) + "/cgroup":                 "0::" + nodeMemoryCgroup,
	} {
		got, e := read(path)
		if e != nil {
			return e
		}
		if strings.TrimSpace(string(got)) != want {
			return errors.New("node effective memory policy mismatch")
		}
	}
	return nil
}

// Read-only enforcement check, shared by fresh completion and completed replay.
// It never adjusts a foreign or changed unit and is not a v2 readiness signal.
func verifyNodeMemory(ctx context.Context, p Plan, pid int) error {
	if p.Config.ResourcePolicy == nil {
		return nil
	}
	if e := memoryKernelBoundary(); e != nil {
		return e
	}
	before, e := boundedMemoryRead("/proc/" + strconv.Itoa(pid) + "/stat")
	if e != nil {
		return e
	}
	observe := func() ([]byte, error) {
		return command(ctx, "/usr/bin/systemctl", "show", nodeUnitName, "--no-pager", "--property=MainPID,ControlGroup,MemoryMax,MemorySwapMax")
	}
	if e := verifyMemoryProcess(p, pid); e != nil {
		return e
	}
	b, e := observe()
	if e != nil {
		return e
	}
	if e = verifyMemoryValues(b, pid, p.Config.ResourcePolicy.Node.MemoryMaxBytes, boundedMemoryRead); e != nil {
		return e
	}
	after, e := boundedMemoryRead("/proc/" + strconv.Itoa(pid) + "/stat")
	if e != nil {
		return e
	}
	// CPU counters legitimately change. Field 22 starttime must not.
	start := func(b []byte) string {
		i := strings.LastIndex(string(b), ") ")
		if i < 0 {
			return ""
		}
		f := strings.Fields(string(b[i+2:]))
		if len(f) < 20 {
			return ""
		}
		return f[19]
	}
	if start(before) == "" || start(before) != start(after) {
		return errors.New("node process changed during memory observation")
	}
	again, e := observe()
	if e != nil {
		return e
	}
	if e = verifyMemoryValues(again, pid, p.Config.ResourcePolicy.Node.MemoryMaxBytes, boundedMemoryRead); e != nil {
		return e
	}
	if e = verifyMemoryProcess(p, pid); e != nil {
		return e
	}
	final, e := boundedMemoryRead("/proc/" + strconv.Itoa(pid) + "/stat")
	if e != nil {
		return e
	}
	if start(before) != start(final) {
		return errors.New("node process changed during memory observation")
	}
	return nil
}

func memoryTotal(b []byte) (uint64, error) {
	var total uint64
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "MemTotal:" {
			continue
		}
		if total != 0 || len(f) != 3 || f[2] != "kB" {
			return 0, errors.New("invalid host memory total")
		}
		n, e := strconv.ParseUint(f[1], 10, 63)
		if e != nil || n == 0 || n > ((1<<63)-1)/1024 {
			return 0, errors.New("invalid host memory total")
		}
		total = n * 1024
	}
	if total == 0 {
		return 0, errors.New("missing host memory total")
	}
	return total, nil
}
func validateMemoryBudget(p Plan, total uint64) error {
	if p.Config.ResourcePolicy == nil {
		return nil
	}
	var runtimeBytes, qualificationBytes uint64
	if r := p.Config.Runtime; r != nil {
		if !r.Capacity.Valid() {
			return errors.New("invalid runtime memory capacity")
		}
		runtimeBytes = uint64(r.Capacity.MemoryMiB) << 20
		if q := r.QualificationReserve; q != nil {
			if !q.Valid() {
				return errors.New("invalid qualification memory capacity")
			}
			qualificationBytes = uint64(q.MemoryMiB) << 20
		}
	}
	return p.Config.ResourcePolicy.Validate(total, runtimeBytes, qualificationBytes)
}
func validateHostMemory(p Plan) error {
	if p.Config.ResourcePolicy == nil {
		return nil
	}
	if e := memoryProcBoundary(); e != nil {
		return e
	}
	b, e := boundedMemoryRead("/proc/meminfo")
	if e != nil {
		return e
	}
	total, e := memoryTotal(b)
	if e != nil {
		return e
	}
	return validateObservedHostMemory(p, total)
}

// validateObservedHostMemory also checks offline observations without reading
// the reviewing machine's /proc. The policy belongs to the reviewed host total.
func validateObservedHostMemory(p Plan, total uint64) error {
	if p.Config.ResourcePolicy == nil {
		return nil
	}
	if total != p.Snapshot.MemoryTotalBytes {
		return errors.New("host total changed since plan")
	}
	return validateMemoryBudget(p, total)
}

func verifyMemoryProcess(p Plan, pid int) error {
	expected, e := os.Stat(releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent")
	if e != nil {
		return e
	}
	actual, e := os.Stat("/proc/" + strconv.Itoa(pid) + "/exe")
	if e != nil {
		return e
	}
	if !os.SameFile(expected, actual) {
		return errors.New("node executable identity mismatch")
	}
	b, e := boundedMemoryRead("/proc/" + strconv.Itoa(pid) + "/status")
	if e != nil {
		return e
	}
	return verifyMemoryCredentials(b)
}
func verifyMemoryCredentials(b []byte) error {
	found := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || (f[0] != "Uid:" && f[0] != "Gid:") {
			continue
		}
		if found[f[0]] || len(f) != 5 {
			return errors.New("invalid node process credentials")
		}
		found[f[0]] = true
		for _, id := range f[1:] {
			if id != "61002" {
				return errors.New("node process credentials changed")
			}
		}
	}
	if len(found) != 2 {
		return errors.New("missing node process credentials")
	}
	return nil
}

// Every helper must continue after a child OOM (INS-37). A nonzero
// limit also requires kernel and supervisor membership checks (INS-04).
func verifyHelperMemoryValues(b []byte, pid int, limit uint64, read func(string) ([]byte, error)) error {
	if len(b) == 0 || len(b) > 4096 || b[len(b)-1] != '\n' {
		return errors.New("invalid helper memory property framing")
	}
	m := map[string]string{}
	for line := range strings.SplitSeq(string(b[:len(b)-1]), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return errors.New("invalid helper memory properties")
		}
		if _, ok = m[k]; ok {
			return errors.New("duplicate helper memory properties")
		}
		switch k {
		case "MainPID", "ControlGroup", "MemoryMax", "OOMPolicy":
		default:
			return errors.New("unknown helper memory property")
		}
		m[k] = v
	}
	if pid <= 1 || m["MainPID"] != strconv.Itoa(pid) || m["ControlGroup"] != helperMemoryCgroup || m["OOMPolicy"] != "continue" {
		return errors.New("helper unit memory policy mismatch")
	}
	if limit == 0 {
		if len(m) != 3 {
			return errors.New("unexpected helper memory property")
		}
		return nil
	}
	if len(m) != 4 || m["MemoryMax"] != strconv.FormatUint(limit, 10) {
		return errors.New("helper unit memory limit mismatch")
	}
	got, e := read("/sys/fs/cgroup" + helperMemoryCgroup + "/memory.max")
	if e != nil {
		return e
	}
	if strings.TrimSpace(string(got)) != strconv.FormatUint(limit, 10) {
		return errors.New("helper effective memory policy mismatch")
	}
	// Opted-in plans require a runtime profile. The helper moves into the
	// supervisor leaf before notifying systemd that it is ready.
	membership, e := read("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if e != nil {
		return e
	}
	if strings.TrimSuffix(string(membership), "\n") != "0::"+helperMemoryCgroup+"/supervisor" {
		return errors.New("helper process cgroup mismatch")
	}
	return nil
}

const helperPolicyFields = "MainPID,ControlGroup,OOMPolicy"

// The unit policy is mandatory even when no MemoryMax is requested.
func verifyHelperMemory(ctx context.Context, p Plan, pid int) error {
	fields := helperPolicyFields
	limit, ok := helperMemoryLimit(p)
	if p.Config.HelperMemoryLimit && !ok {
		return errors.New("invalid helper memory limit")
	}
	if ok {
		if e := memoryKernelBoundary(); e != nil {
			return e
		}
		fields += ",MemoryMax"
	}
	b, e := command(ctx, "/usr/bin/systemctl", "show", helperUnitName, "--no-pager", "--property="+fields)
	if e != nil {
		return e
	}
	return verifyHelperMemoryValues(b, pid, limit, boundedMemoryRead)
}
