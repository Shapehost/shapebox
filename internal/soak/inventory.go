package soak

import (
	"bufio"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Kernel-object inventory. `soak-harness inventory` runs read-only on a node
// before and after a soak and writes the node's network namespaces, TAP/TUN
// devices, cgroups, bound loop devices, device-mapper devices and mounts. The
// report compares each node's final inventory with its baseline: an object
// present only in the final one is a leak.

// ObjectKind is one class of kernel object.
type ObjectKind string

const (
	KindNetns  ObjectKind = "netns"
	KindTap    ObjectKind = "tap"
	KindCgroup ObjectKind = "cgroup"
	KindLoop   ObjectKind = "loop"
	KindDM     ObjectKind = "dm"
	KindMount  ObjectKind = "mount"
)

// ObjectKinds lists every kind in report order.
var ObjectKinds = []ObjectKind{KindNetns, KindTap, KindCgroup, KindLoop, KindDM, KindMount}

// InventoryVersion is the inventory file format.
const InventoryVersion = 1

// Inventory is one node's kernel objects at one moment.
type Inventory struct {
	Version int       `json:"version"`
	Node    string    `json:"node"`
	Taken   time.Time `json:"taken"`
	// Objects holds sorted, unique identities per kind.
	Objects map[ObjectKind][]string `json:"objects"`
}

// inventoryLimit bounds each kind so a runaway leak cannot exhaust memory.
const inventoryLimit = 200000
const maxInventoryBytes = 64 << 20

// nodeName is a safe node label (also a file name component).
var nodeName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// CollectInventory reads the inventory under root ("/" on a node; a fixture
// directory in tests). It only reads.
func CollectInventory(root, node string) (Inventory, error) {
	if !nodeName.MatchString(node) {
		return Inventory{}, errors.New("node name must match [A-Za-z0-9_.-]{1,64}")
	}
	inv := Inventory{Version: InventoryVersion, Node: node, Taken: time.Now().UTC(), Objects: map[ObjectKind][]string{}}
	at := func(p string) string { return filepath.Join(root, p) }
	steps := []struct {
		kind ObjectKind
		fn   func() ([]string, error)
	}{
		{KindNetns, func() ([]string, error) { return netns(at("run/netns"), at("proc")) }},
		{KindTap, func() ([]string, error) { return taps(at("sys/class/net")) }},
		{KindCgroup, func() ([]string, error) { return cgroups(at("sys/fs/cgroup")) }},
		{KindLoop, func() ([]string, error) { return blockDevices(at("sys/block"), "loop/backing_file") }},
		{KindDM, func() ([]string, error) { return blockDevices(at("sys/block"), "dm/name") }},
		{KindMount, func() ([]string, error) { return mounts(at("proc/self/mountinfo")) }},
	}
	for _, s := range steps {
		v, err := s.fn()
		if err != nil {
			return Inventory{}, fmt.Errorf("%s: %w", s.kind, err)
		}
		if len(v) > inventoryLimit {
			return Inventory{}, fmt.Errorf("%s: more than %d objects", s.kind, inventoryLimit)
		}
		inv.Objects[s.kind] = uniqueSorted(v)
	}
	return inv, nil
}

func uniqueSorted(v []string) []string {
	sort.Strings(v)
	out := v[:0]
	for i, s := range v {
		if i == 0 || s != v[i-1] {
			out = append(out, s)
		}
	}
	return append([]string{}, out...)
}

// readDirOptional lists a directory; a missing directory is empty.
func readDirOptional(dir string) ([]os.DirEntry, error) {
	e, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return e, err
}

// netns lists named namespaces (/run/netns entries) and every distinct
// network namespace a process holds (by nsfs inode).
func netns(named, proc string) ([]string, error) {
	var out []string
	e, err := readDirOptional(named)
	if err != nil {
		return nil, err
	}
	for _, d := range e {
		out = append(out, "name:"+d.Name())
	}
	pids, err := readDirOptional(proc)
	if err != nil {
		return nil, err
	}
	for _, d := range pids {
		if strings.Trim(d.Name(), "0123456789") != "" {
			continue
		}
		// A process may exit while it is read; that is not an error.
		link, err := os.Readlink(filepath.Join(proc, d.Name(), "ns", "net"))
		if err != nil {
			continue
		}
		if ino, ok := strings.CutPrefix(link, "net:["); ok && strings.HasSuffix(ino, "]") {
			out = append(out, "inode:"+strings.TrimSuffix(ino, "]"))
		}
	}
	return out, nil
}

// taps lists TUN/TAP interfaces (those exposing tun_flags) in this namespace.
func taps(dir string) ([]string, error) {
	e, err := readDirOptional(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range e {
		if _, err := os.Stat(filepath.Join(dir, d.Name(), "tun_flags")); err == nil {
			out = append(out, d.Name())
		}
	}
	return out, nil
}

// cgroups lists every cgroup directory (v2 unified hierarchy) relative to
// the mount, without following symlinks.
func cgroups(root string) ([]string, error) {
	if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			// A cgroup removed while it is walked is not an error.
			if errors.Is(err, fs.ErrNotExist) {
				return fs.SkipDir
			}
			return err
		}
		if !d.IsDir() || p == root {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, filepath.ToSlash(rel))
		if len(out) > inventoryLimit {
			return errors.New("too many cgroups")
		}
		return nil
	})
	return out, err
}

// blockDevices lists block devices that expose attr (only bound loop
// devices have loop/backing_file; only device-mapper devices have dm/name).
// The identity is the device name and the attribute's first line, so a loop
// device bound to another file counts as a different object.
func blockDevices(dir, attr string) ([]string, error) {
	e, err := readDirOptional(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range e {
		b, err := os.ReadFile(filepath.Join(dir, d.Name(), attr))
		if err != nil {
			// An unbound loop device has no backing_file.
			continue
		}
		v, _, _ := strings.Cut(string(b), "\n")
		out = append(out, d.Name()+"="+v)
	}
	return out, nil
}

// mounts lists "mountpoint fstype source" from a mountinfo file.
func mounts(path string) ([]string, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		pre, post, ok := strings.Cut(sc.Text(), " - ")
		// Unicode whitespace in the bind source must not shift the target
		// into a different inventory class or into the login ignore list.
		a, b := strings.Split(pre, " "), strings.Split(post, " ")
		if !ok || len(a) < 6 || len(b) < 3 || slices.Contains(a, "") || slices.Contains(b, "") {
			return nil, errors.New("malformed mountinfo line")
		}
		out = append(out, a[4]+" "+b[0]+" "+b[1])
	}
	return out, sc.Err()
}

// defaultIgnore lists objects that churn without the platform: the login
// session of the operator taking the inventory and per-user runtime mounts.
var defaultIgnore = map[ObjectKind]*regexp.Regexp{
	KindCgroup: regexp.MustCompile(`^user\.slice(/|$)`),
	KindMount:  regexp.MustCompile(`^/run/user/`),
}

// Inventory status values.
const (
	InventoryPass       = "pass"
	InventoryLeaked     = "leaked"
	InventoryIncomplete = "incomplete"
)

// InventoryDiff is the typed comparison of one node's inventories.
type InventoryDiff struct {
	Node string `json:"node"`
	// Status is pass, leaked (objects only in the final inventory) or
	// incomplete (a baseline or final inventory is missing or invalid).
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	// Leaked are objects present only in the final inventory; Released are
	// objects present only in the baseline (informational).
	Leaked   map[ObjectKind][]string `json:"leaked,omitempty"`
	Released map[ObjectKind][]string `json:"released,omitempty"`
	// Baseline and Final count objects per kind after the ignore rules.
	Baseline map[ObjectKind]int `json:"baseline,omitempty"`
	Final    map[ObjectKind]int `json:"final,omitempty"`
}

// CompareInventories compares one node's baseline and final inventories.
func CompareInventories(base, final Inventory) InventoryDiff {
	d := InventoryDiff{Node: base.Node, Status: InventoryPass, Leaked: map[ObjectKind][]string{}, Released: map[ObjectKind][]string{}, Baseline: map[ObjectKind]int{}, Final: map[ObjectKind]int{}}
	if err := validInventory(base); err != nil {
		return InventoryDiff{Node: base.Node, Status: InventoryIncomplete, Detail: "baseline: " + err.Error()}
	}
	if err := validInventory(final); err != nil {
		return InventoryDiff{Node: base.Node, Status: InventoryIncomplete, Detail: "final: " + err.Error()}
	}
	if base.Node != final.Node {
		return InventoryDiff{Node: base.Node, Status: InventoryIncomplete, Detail: "baseline and final inventories name different nodes"}
	}
	if !final.Taken.After(base.Taken) {
		return InventoryDiff{Node: base.Node, Status: InventoryIncomplete, Detail: "final inventory is not later than the baseline"}
	}
	for _, k := range ObjectKinds {
		b, f := kept(k, base.Objects[k]), kept(k, final.Objects[k])
		d.Baseline[k], d.Final[k] = len(b), len(f)
		if v := minus(f, b); len(v) > 0 {
			d.Leaked[k] = v
		}
		if v := minus(b, f); len(v) > 0 {
			d.Released[k] = v
		}
	}
	if len(d.Leaked) > 0 {
		d.Status = InventoryLeaked
		var parts []string
		for _, k := range ObjectKinds {
			if n := len(d.Leaked[k]); n > 0 {
				parts = append(parts, fmt.Sprintf("%s=%d", k, n))
			}
		}
		d.Detail = "objects only in the final inventory: " + strings.Join(parts, " ")
	}
	return d
}

func validInventory(inv Inventory) error {
	if inv.Version != InventoryVersion {
		return fmt.Errorf("unsupported inventory version %d", inv.Version)
	}
	if !nodeName.MatchString(inv.Node) || inv.Taken.IsZero() {
		return errors.New("inventory lacks node or time")
	}
	for _, k := range ObjectKinds {
		objects := inv.Objects[k]
		if objects == nil {
			return fmt.Errorf("inventory lacks %s", k)
		}
		if len(objects) > inventoryLimit {
			return fmt.Errorf("inventory exceeds %s limit", k)
		}
		for i, name := range objects {
			if name == "" || (i > 0 && objects[i-1] >= name) {
				return fmt.Errorf("inventory needs sorted unique nonempty %s identities", k)
			}
		}
	}
	for k := range inv.Objects {
		if !knownKind(k) {
			return errors.New("unknown inventory object kind")
		}
	}
	return nil
}

func knownKind(k ObjectKind) bool {
	for _, o := range ObjectKinds {
		if o == k {
			return true
		}
	}
	return false
}

func kept(k ObjectKind, v []string) map[string]bool {
	out := map[string]bool{}
	for _, s := range v {
		if re := defaultIgnore[k]; re != nil && re.MatchString(s) {
			continue
		}
		out[s] = true
	}
	return out
}

func minus(a, b map[string]bool) []string {
	var out []string
	for s := range a {
		if !b[s] {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// InventoryDir is the run subdirectory holding node inventories, named
// <node>.baseline.json and <node>.final.json.
const InventoryDir = "inventory"

// Inventory file suffixes.
const (
	InventoryBaseline = ".baseline.json"
	InventoryFinal    = ".final.json"
)

// nodeInventories is one node's recorded inventory pair; a nil member is
// missing and err records an unreadable or invalid file.
type nodeInventories struct {
	node        string
	base, final *Inventory
	err         error
}

// readInventories loads dir/inventory. A run without the directory has no
// inventories (nil, nil).
func readInventories(dir string) ([]nodeInventories, error) {
	e, err := os.ReadDir(filepath.Join(dir, InventoryDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	byNode := map[string]*nodeInventories{}
	for _, f := range e {
		name := f.Name()
		var node string
		var final bool
		switch {
		case strings.HasSuffix(name, InventoryBaseline):
			node = strings.TrimSuffix(name, InventoryBaseline)
		case strings.HasSuffix(name, InventoryFinal):
			node, final = strings.TrimSuffix(name, InventoryFinal), true
		default:
			continue
		}
		if !nodeName.MatchString(node) {
			return nil, fmt.Errorf("invalid inventory file name %q", name)
		}
		n := byNode[node]
		if n == nil {
			n = &nodeInventories{node: node}
			byNode[node] = n
		}
		inv, err := ReadInventoryFile(filepath.Join(dir, InventoryDir, name))
		if err == nil && inv.Node != node {
			err = fmt.Errorf("%s names node %q", name, inv.Node)
		}
		if err != nil {
			n.err = errors.Join(n.err, err)
			continue
		}
		if final {
			n.final = &inv
		} else {
			n.base = &inv
		}
	}
	out := make([]nodeInventories, 0, len(byNode))
	for _, n := range byNode {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].node < out[j].node })
	return out, nil
}

// readEvidence reads one bounded regular JSON file. Do not copy private
// path names, invalid object names or decoder snippets into shared reports.
func readEvidence(path string, limit int64, dst any) ([]byte, bool) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(st, actual) {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) != st.Size() || jsonv2.Unmarshal(raw, dst, jsonv2.RejectUnknownMembers(true)) != nil {
		return nil, false
	}
	return raw, true
}

// ReadInventoryFile reads one inventory file strictly and validates it.
func ReadInventoryFile(path string) (Inventory, error) {
	var inv Inventory
	if _, ok := readEvidence(path, maxInventoryBytes, &inv); !ok {
		return Inventory{}, errors.New("invalid inventory file")
	}
	return inv, validInventory(inv)
}

// diffOf compares one node's recorded pair.
func diffOf(n nodeInventories) InventoryDiff {
	switch {
	case n.err != nil:
		return InventoryDiff{Node: n.node, Status: InventoryIncomplete, Detail: n.err.Error()}
	case n.base == nil:
		return InventoryDiff{Node: n.node, Status: InventoryIncomplete, Detail: "baseline inventory missing"}
	case n.final == nil:
		return InventoryDiff{Node: n.node, Status: InventoryIncomplete, Detail: "final inventory missing"}
	}
	return CompareInventories(*n.base, *n.final)
}

// addKernel adds the kernel_objects check: skipped without inventories,
// otherwise one check per node that passes only when nothing leaked.
func addKernel(rep *Report, inv []nodeInventories) {
	if len(inv) == 0 {
		rep.Checks = append(rep.Checks, Check{Name: "kernel_objects", Status: "skipped", Detail: "no node inventories recorded (" + InventoryDir + "/)"})
		return
	}
	for _, n := range inv {
		d := diffOf(n)
		if d.Status != InventoryIncomplete && (n.base.Taken.After(rep.Started) || n.final.Taken.Before(rep.Finished)) {
			d = InventoryDiff{Node: n.node, Status: InventoryIncomplete, Detail: "inventories do not span the full run"}
		}
		rep.Kernel = append(rep.Kernel, d)
		c := Check{Name: "kernel_objects", Target: d.Node, Status: statusOf(d.Status == InventoryPass), Limit: "no object only in the final inventory", Detail: d.Status}
		if d.Detail != "" {
			c.Detail += ": " + d.Detail
		}
		for _, k := range ObjectKinds {
			c.Baseline += float64(d.Baseline[k])
			c.Final += float64(d.Final[k])
		}
		rep.Checks = append(rep.Checks, c)
	}
	rep.Pass = passOf(rep.Checks)
}

// WriteInventory writes an inventory as indented JSON.
func WriteInventory(path string, inv Inventory) error {
	if err := validInventory(inv); err != nil {
		return err
	}
	b, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return err
	}
	if len(b) >= maxInventoryBytes {
		return errors.New("inventory exceeds file size limit")
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}
