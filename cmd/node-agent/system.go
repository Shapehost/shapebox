package main

import (
	"bufio"
	"bytes"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/metrics"
)

// filesystemVolumes is the closed set of monitored filesystem names. "state"
// is always the node state directory; the others come from the optional
// metrics_filesystems configuration. Paths are never label values.
var filesystemVolumes = []string{"state", "runtime", "checkpoint", "snapshot", "publication", "scratch"}

type filesystemStat struct {
	free, size, inodes float64
}

// observeFilesystems refreshes headroom gauges for the configured volumes.
// A failed statfs drops the headroom series but keeps a failure signal.
func (m *nodeMetrics) observeFilesystems() {
	if m == nil || len(m.volumes) == 0 {
		return
	}
	names := slices.Sorted(maps.Keys(m.volumes))
	var free, size, inodes, readable []metrics.Sample
	for _, name := range names {
		st, ok := statFilesystem(m.volumes[name])
		if !ok {
			readable = append(readable, metrics.Sample{Labels: []string{name}, Value: 0})
			continue
		}
		readable = append(readable, metrics.Sample{Labels: []string{name}, Value: 1})
		free = append(free, metrics.Sample{Labels: []string{name}, Value: st.free})
		size = append(size, metrics.Sample{Labels: []string{name}, Value: st.size})
		inodes = append(inodes, metrics.Sample{Labels: []string{name}, Value: st.inodes})
	}
	m.fsFree.Replace(free)
	m.fsSize.Replace(size)
	m.fsInodes.Replace(inodes)
	m.fsReadable.Replace(readable)
}

// cgroupValues caches the helper service cgroup and kernel OOM counters read
// once per run-loop iteration; scrapes read only these atomics.
type cgroupValues struct {
	oom, oomKill, pids, memory, hostOOMKill atomic.Uint64
	known                                   atomic.Uint32 // bit set of populated values
}

const (
	knownOOM = 1 << iota
	knownOOMKill
	knownPids
	knownMemory
	knownHostOOMKill
)

func (c *cgroupValues) load(v *atomic.Uint64, bit uint32) float64 {
	if c.known.Load()&bit == 0 {
		return math.NaN()
	}
	return float64(v.Load())
}

func (c *cgroupValues) store(v *atomic.Uint64, bit uint32, value uint64) {
	v.Store(value)
	for {
		old := c.known.Load()
		if c.known.CompareAndSwap(old, old|bit) {
			return
		}
	}
}

// helperCgroupRoot is the delegated cgroup that contains the helper and every
// jailer/Firecracker process it launches.
var helperCgroupRoot = hostruntime.DelegatedCgroupRoot

func registerCgroupMetrics(r *metrics.Registry, m *nodeMetrics) error {
	c := &m.cgroup
	for _, d := range []struct {
		name, help string
		counter    bool
		v          *atomic.Uint64
		bit        uint32
	}{
		{"shapebox_node_helper_cgroup_oom_events_total", "memory.events oom count for the helper service cgroup subtree (NaN when unreadable).", true, &c.oom, knownOOM},
		{"shapebox_node_helper_cgroup_oom_kills_total", "memory.events oom_kill count for the helper service cgroup subtree, including VMMs (NaN when unreadable).", true, &c.oomKill, knownOOMKill},
		{"shapebox_node_helper_cgroup_pids", "Tasks in the helper service cgroup subtree: helper, jailers and VMMs (NaN when unreadable).", false, &c.pids, knownPids},
		{"shapebox_node_helper_cgroup_memory_bytes", "memory.current of the helper service cgroup subtree (NaN when unreadable).", false, &c.memory, knownMemory},
		{"shapebox_node_host_oom_kills_total", "Kernel-wide OOM kills from /proc/vmstat (NaN when unreadable).", true, &c.hostOOMKill, knownHostOOMKill},
	} {
		d := d
		fn := func() float64 { return c.load(d.v, d.bit) }
		var err error
		if d.counter {
			err = r.NewCounterFunc(d.name, d.help, fn)
		} else {
			err = r.NewGaugeFunc(d.name, d.help, fn)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// observeCgroup refreshes cgroup counters. Unreadable files keep the
// previous value (or NaN before the first successful read).
func (m *nodeMetrics) observeCgroup() {
	if m == nil {
		return
	}
	c := &m.cgroup
	if events, ok := readKeyed(filepath.Join(helperCgroupRoot, "memory.events")); ok {
		if v, ok := events["oom"]; ok {
			c.store(&c.oom, knownOOM, v)
		}
		if v, ok := events["oom_kill"]; ok {
			c.store(&c.oomKill, knownOOMKill, v)
		}
	}
	if v, ok := readUint(filepath.Join(helperCgroupRoot, "pids.current")); ok {
		c.store(&c.pids, knownPids, v)
	}
	if v, ok := readUint(filepath.Join(helperCgroupRoot, "memory.current")); ok {
		c.store(&c.memory, knownMemory, v)
	}
	if vmstat, ok := readKeyed("/proc/vmstat"); ok {
		if v, ok := vmstat["oom_kill"]; ok {
			c.store(&c.hostOOMKill, knownHostOOMKill, v)
		}
	}
}

const maxKernelFileBytes = 64 << 10

func readSmall(path string) ([]byte, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	b := make([]byte, maxKernelFileBytes+1)
	n, _ := f.Read(b)
	if n == 0 || n > maxKernelFileBytes {
		return nil, false
	}
	return b[:n], true
}

func readUint(path string) (uint64, bool) {
	b, ok := readSmall(path)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(string(bytes.TrimSpace(b)), 10, 64)
	return v, err == nil
}

// readKeyed parses "key value" lines (memory.events, /proc/vmstat).
func readKeyed(path string) (map[string]uint64, bool) {
	b, ok := readSmall(path)
	if !ok {
		return nil, false
	}
	out := map[string]uint64{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := bytes.Fields(sc.Bytes())
		if len(f) != 2 {
			continue
		}
		if v, err := strconv.ParseUint(string(f[1]), 10, 64); err == nil {
			out[string(f[0])] = v
		}
	}
	return out, true
}
