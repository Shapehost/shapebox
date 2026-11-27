package createkill

import (
	"bufio"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/ccycv/agents-cloud/internal/hostpath"
)

// Fixed binaries of the read set. Their arguments are all read-only listings.
const (
	IPBinary  = "/usr/sbin/ip"
	NFTBinary = "/usr/sbin/nft"
)

// Observer is the read-only surface of Absence: file reads, fixed listing
// commands and one CP metrics GET. It has no write method.
type Observer interface {
	Reader
	Run(argv ...string) ([]byte, error)
	// Metrics returns the CP's Prometheus text, or an error.
	Metrics() (string, error)
}

// AbsenceRequest is one absence-check invocation.
type AbsenceRequest struct {
	RunID       string
	Operation   string
	Owner       string
	NetworkMode string // isolated_no_nic or restricted_ipv4_egress
	Workspace   string
	// C0 is the CP reservation baseline per resource; nil skips the CP
	// class, which then reads "not_checked" and blocks both verdicts.
	C0 map[string]float64
}

// Class states.
const (
	Gone       = "gone"
	Created    = "created"
	Mixed      = "mixed"
	NotChecked = "not_checked"
	// NotApplicable is a class the network mode never creates, observed absent.
	NotApplicable = "not_applicable"
)

// Class is one resource class of the report.
type Class struct {
	Name   string   `json:"name"`
	State  string   `json:"state"`
	Detail []string `json:"detail,omitempty"`
}

// AbsenceReport is the JSON the absence check prints.
type AbsenceReport struct {
	Schema    string  `json:"schema"`
	RunID     string  `json:"run_id"`
	Operation string  `json:"operation"`
	Owner     string  `json:"owner"`
	Mode      string  `json:"network_mode"`
	Classes   []Class `json:"classes"`
	// Hostile lists names that are links or unreadable; any makes the
	// verdict mixed.
	Hostile []string `json:"hostile_names,omitempty"`
	// Verdict is full_cleanup, full_create or mixed.
	Verdict string `json:"verdict"`
}

func class(name string, gone, created bool, detail ...string) Class {
	c := Class{Name: name, State: Mixed, Detail: detail}
	switch {
	case gone && !created:
		c.State = Gone
	case created && !gone:
		c.State = Created
	}
	return c
}

func describe(rs ...Record) []string {
	var out []string
	for _, r := range rs {
		if r.State != Absent {
			out = append(out, r.Path+" "+string(r.State)+" "+strconv.FormatInt(r.Size, 10))
		}
	}
	return out
}

func allState(s State, rs ...Record) bool {
	for _, r := range rs {
		if r.State != s {
			return false
		}
	}
	return true
}

// nftTables parses `nft -j list tables` into "family name" strings.
func nftTables(raw []byte) ([]string, error) {
	var v struct {
		Nftables []struct {
			Table *struct {
				Family string `json:"family"`
				Name   string `json:"name"`
			} `json:"table"`
		} `json:"nftables"`
	}
	if e := json.Unmarshal(raw, &v); e != nil || v.Nftables == nil {
		return nil, errors.New("invalid nft listing")
	}
	var out []string
	for _, x := range v.Nftables {
		if x.Table != nil {
			out = append(out, x.Table.Family+" "+x.Table.Name)
		}
	}
	return out, nil
}

func ipLinks(raw []byte) ([]string, error) {
	var v []struct {
		Name string `json:"ifname"`
	}
	if e := json.Unmarshal(raw, &v); e != nil {
		return nil, errors.New("invalid ip link listing")
	}
	var out []string
	for _, x := range v {
		out = append(out, x.Name)
	}
	return out, nil
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ReservedCapacity parses agents_cloud_capacity_reserved{resource="…"}.
func ReservedCapacity(text string) (map[string]float64, error) {
	out := map[string]float64{}
	s := bufio.NewScanner(strings.NewReader(text))
	for s.Scan() {
		line := s.Text()
		const p = `agents_cloud_capacity_reserved{resource="`
		if !strings.HasPrefix(line, p) {
			continue
		}
		rest := line[len(p):]
		i := strings.Index(rest, `"} `)
		if i <= 0 {
			return nil, errors.New("invalid capacity sample")
		}
		v, e := strconv.ParseFloat(strings.TrimSpace(rest[i+3:]), 64)
		if e != nil {
			return nil, errors.New("invalid capacity value")
		}
		out[rest[:i]] = v
	}
	if len(out) == 0 {
		return nil, errors.New("no capacity samples")
	}
	return out, nil
}

// vmmPIDs lists processes whose argv names firecracker or jailer and the
// operation id.
func vmmPIDs(o Observer, op string) ([]string, bool) {
	names, e := o.List("/proc")
	if e != nil {
		return nil, false
	}
	var out []string
	for _, n := range names {
		pid, e := strconv.Atoi(n)
		if e != nil || pid <= 0 {
			continue
		}
		p, e := hostpath.Join("/proc", strconv.Itoa(pid), "cmdline")
		if e != nil {
			continue
		}
		b, e := o.ReadFile(p, 1<<16)
		if e != nil {
			continue // exited
		}
		argv := strings.ReplaceAll(string(b), "\x00", " ")
		if strings.Contains(argv, op) && (strings.Contains(argv, "firecracker") || strings.Contains(argv, "jailer")) {
			out = append(out, n)
		}
	}
	return out, true
}

// Absence runs the read set of one operation and classifies every resource
// class. It never writes: Observer has no write method and every command is
// a listing.
func Absence(o Observer, q AbsenceRequest) (*AbsenceReport, error) {
	if q.NetworkMode != "isolated_no_nic" && q.NetworkMode != "restricted_ipv4_egress" {
		return nil, errors.New("network mode")
	}
	n, e := NewNames(q.Workspace, q.Operation, q.Owner)
	if e != nil || q.Owner == "" {
		return nil, errors.New("invalid identity")
	}
	restricted := q.NetworkMode == "restricted_ipv4_egress"
	ob := Observe(o, n)
	rep := &AbsenceReport{Schema: "lw4-create-absence/v1", RunID: q.RunID, Operation: q.Operation, Owner: q.Owner, Mode: q.NetworkMode}
	add := func(c Class) { rep.Classes = append(rep.Classes, c) }

	// Helper records: the route and any other fleet name of the operation.
	fleet := readDir(o, n.Route[:strings.LastIndexByte(n.Route, '/')])
	var extra []string
	for _, name := range fleet.Names {
		if strings.HasPrefix(name, q.Operation) && name != q.Operation+".json" {
			extra = append(extra, name)
		}
	}
	routeMode := true
	if ob.Route.State == Complete {
		b, _ := o.ReadFile(n.Route, recordBound)
		var v struct {
			NetworkMode string `json:"network_mode"`
		}
		routeMode = json.Unmarshal(b, &v) == nil && v.NetworkMode == q.NetworkMode
	}
	add(class("route", ob.Route.State == Absent && len(extra) == 0 && !fleet.Hostile,
		ob.Route.State == Complete && routeMode && len(extra) == 0, append(describe(ob.Route), extra...)...))
	add(class("owner_workspace", !ob.OwnerDir.Exists, ob.OwnerDir.Exists && !ob.OwnerDir.Hostile, ob.OwnerDir.Names...))
	// Any other record of the operation in the journal or ownership
	// directory (a stop intent, a checkpoint record) is neither outcome.
	others := func(d Dir, known ...string) []string {
		var out []string
		for _, name := range d.Names {
			if strings.HasPrefix(name, q.Operation+".") && !has(known, strings.TrimPrefix(name, q.Operation)) {
				out = append(out, name)
			}
		}
		return out
	}
	journalExtra := others(ob.JournalDir, ".intent.json", ".started.json", ".stopped.json")
	ownershipExtra := others(ob.OwnershipDir, ".prepared.json", ".launched.json", ".receipt.json")
	add(class("lifecycle_records", allState(Absent, ob.Intent, ob.Started, ob.Stopped) && len(journalExtra) == 0,
		allState(Complete, ob.Intent, ob.Started) && ob.Stopped.State == Absent && len(journalExtra) == 0, append(describe(ob.Intent, ob.Started, ob.Stopped), journalExtra...)...))
	jail, jailBad := exists(o, n.JailDir)
	add(class("disks_and_jail", !ob.DisksDir.Exists && !jail, ob.DisksDir.Exists && jail && !jailBad && !ob.DisksDir.Hostile, ob.DisksDir.Names...))
	add(class("ownership_records", allState(Absent, ob.Prepared, ob.Launched, ob.Receipt) && len(ownershipExtra) == 0,
		allState(Complete, ob.Prepared, ob.Launched) && ob.Receipt.State == Absent && len(ownershipExtra) == 0, append(describe(ob.Prepared, ob.Launched, ob.Receipt), ownershipExtra...)...))

	// Network classes. Isolated mode makes only the namespace
	// (internal/hostruntime/persistent_linux.go:237-262): every other network
	// object must be absent in both outcomes.
	modal := func(name string, present bool, created bool, detail ...string) Class {
		if !restricted {
			if present {
				return Class{Name: name, State: Mixed, Detail: append([]string{"present in isolated mode"}, detail...)}
			}
			return Class{Name: name, State: NotApplicable}
		}
		return class(name, !present, present && created, detail...)
	}
	released, active := Record{State: Absent}, Record{State: Absent}
	claimsOK := true
	for _, r := range ob.Claims {
		switch {
		case strings.HasSuffix(r.Path, ".released.json"):
			released = r
		case strings.HasSuffix(r.Path, ".active.json"):
			active = r
		}
		claimsOK = claimsOK && r.State == Complete
	}
	switch {
	case !claimsOK:
		add(Class{Name: "network_claim", State: Mixed, Detail: describe(ob.Claims...)})
	case restricted && len(ob.Claims) > 0 && released.State == Complete:
		add(Class{Name: "network_claim", State: Gone, Detail: describe(ob.Claims...)})
	default:
		add(modal("network_claim", len(ob.Claims) > 0, active.State == Complete && released.State == Absent, describe(ob.Claims...)...))
	}
	add(class("netns", !ob.Netns, ob.Netns, n.Netns))
	add(modal("host_veth", ob.HostVeth, true, n.VethName))
	if hostTables, e := runTables(o, NFTBinary, "-j", "list", "tables"); e != nil {
		add(Class{Name: "nft_host", State: Mixed, Detail: []string{e.Error()}})
	} else {
		add(modal("nft_host", has(hostTables, "inet "+n.Table), true, "inet "+n.Table))
	}
	// Namespace contents exist only with the namespace.
	if !ob.Netns {
		add(modal("netns_links", false, false))
		add(modal("nft_netns", false, false))
	} else {
		raw, e := o.Run(IPBinary, "-n", n.NetnsName, "-j", "link", "show")
		links, pe := ipLinks(raw)
		if e != nil || pe != nil {
			add(Class{Name: "netns_links", State: Mixed, Detail: []string{"listing failed"}})
		} else {
			tap, inner := has(links, "tap0"), has(links, n.InnerVeth)
			add(modal("netns_links", tap || inner, tap && inner, links...))
		}
		if tables, e := runTables(o, IPBinary, "netns", "exec", n.NetnsName, NFTBinary, "-j", "list", "tables"); e != nil {
			add(Class{Name: "nft_netns", State: Mixed, Detail: []string{e.Error()}})
		} else {
			inet, arp := has(tables, "inet "+n.Table), has(tables, "arp "+n.Table)
			add(modal("nft_netns", inet || arp, inet && arp, tables...))
		}
	}

	vmms, ok := vmmPIDs(o, q.Operation)
	var procs []int
	if ob.Cgroup {
		procs, e = readProcs(o, n.Cgroup+"/cgroup.procs")
		ok = ok && e == nil
	}
	adopted := len(vmms) > 0
	for _, v := range vmms {
		pid, _ := strconv.Atoi(v)
		found := false
		for _, p := range procs {
			found = found || p == pid
		}
		adopted = adopted && found
	}
	if !ok {
		add(Class{Name: "cgroup_and_vmm", State: Mixed, Detail: []string{"unreadable"}})
	} else {
		add(class("cgroup_and_vmm", !ob.Cgroup && len(vmms) == 0, ob.Cgroup && adopted, append(vmms, "cgroup_procs="+strconv.Itoa(len(procs)))...))
	}

	if q.C0 == nil {
		add(Class{Name: "cp_capacity", State: NotChecked})
	} else if text, e := o.Metrics(); e != nil {
		add(Class{Name: "cp_capacity", State: Mixed, Detail: []string{"metrics unavailable"}})
	} else if now, e := ReservedCapacity(text); e != nil {
		add(Class{Name: "cp_capacity", State: Mixed, Detail: []string{e.Error()}})
	} else {
		equal, above := len(now) == len(q.C0), false
		var d []string
		for k, v := range q.C0 {
			w, ok := now[k]
			equal = equal && ok && w == v
			above = above || ok && w > v
			d = append(d, k+"="+strconv.FormatFloat(w, 'f', -1, 64)+" c0="+strconv.FormatFloat(v, 'f', -1, 64))
		}
		add(class("cp_capacity", equal, above, sortStrings(d)...))
	}

	gone, created := true, true
	for _, c := range rep.Classes {
		gone = gone && (c.State == Gone || c.State == NotApplicable)
		created = created && (c.State == Created || c.State == NotApplicable)
	}
	rep.Hostile = ob.HostileNames
	if fleet.Hostile {
		rep.Hostile = append(rep.Hostile, fleet.Path)
	}
	switch {
	case len(rep.Hostile) > 0:
		rep.Verdict = Mixed
	case gone:
		rep.Verdict = "full_cleanup"
	case created:
		rep.Verdict = "full_create"
	default:
		rep.Verdict = Mixed
	}
	return rep, nil
}

func runTables(o Observer, argv ...string) ([]string, error) {
	raw, e := o.Run(argv...)
	if e != nil {
		return nil, errors.New("nft listing failed")
	}
	return nftTables(raw)
}

func sortStrings(s []string) []string {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	return s
}
