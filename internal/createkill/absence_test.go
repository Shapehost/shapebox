//go:build linux

package createkill

import (
	"strings"
	"testing"
)

const (
	hostNFT   = NFTBinary + " -j list tables"
	nsLinks   = IPBinary + " -n ac-persistent-" + tOP + " -j link show"
	nsNFT     = IPBinary + " netns exec ac-persistent-" + tOP + " " + NFTBinary + " -j list tables"
	noTables  = `{"nftables":[{"metainfo":{"version":"1.0.9"}}]}`
	tableJSON = `{"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"acpn_0123456789ab","handle":1}},{"table":{"family":"arp","name":"acpn_0123456789ab","handle":2}}]}`
	hostTable = `{"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"acpn_0123456789ab","handle":1}}]}`
	c0Text    = "agents_cloud_capacity_reserved{resource=\"vcpu\"} 0\nagents_cloud_capacity_reserved{resource=\"memory_mib\"} 0\n"
	busyText  = "# TYPE x gauge\nagents_cloud_capacity_reserved{resource=\"vcpu\"} 2\nagents_cloud_capacity_reserved{resource=\"memory_mib\"} 1024\n"
)

func absenceRequest(mode string) AbsenceRequest {
	return AbsenceRequest{RunID: tRun, Operation: tOP, Owner: tOWN, NetworkMode: mode, Workspace: tWS,
		C0: map[string]float64{"vcpu": 0, "memory_mib": 0}}
}

func fullCreate(restricted bool) *fakeHost {
	h := newHost()
	step(h.fakeFS, 12, restricted)
	h.metrics = busyText
	if restricted {
		h.netLinks[hostNFT] = hostTable
		h.netLinks[nsLinks] = `[{"ifname":"lo"},{"ifname":"acpi0123456789"},{"ifname":"tap0"}]`
		h.netLinks[nsNFT] = tableJSON
	} else {
		h.netLinks[hostNFT] = noTables
		h.netLinks[nsLinks] = `[{"ifname":"lo"}]`
		h.netLinks[nsNFT] = noTables
	}
	return h
}

func fullCleanup(restricted bool) *fakeHost {
	h := newHost()
	h.mkdir(tWS + "/fleet")
	h.mkdir("/proc/1")
	h.put("/proc/1/cmdline", "/sbin/init")
	if restricted {
		h.put(names("").Claims[".released.json"], `{"id":"`+tOP+`"}`)
	}
	h.netLinks[hostNFT] = noTables
	h.metrics = c0Text
	return h
}

func classes(r *AbsenceReport) map[string]string {
	m := map[string]string{}
	for _, c := range r.Classes {
		m[c.Name] = c.State
	}
	return m
}

func checkAbsence(t *testing.T, name string, h *fakeHost, mode, verdict string, want map[string]string) {
	t.Helper()
	r, e := Absence(h, absenceRequest(mode))
	if e != nil {
		t.Fatalf("%s: %v", name, e)
	}
	got := classes(r)
	if r.Verdict != verdict {
		t.Errorf("%s: verdict %s, want %s; classes %v", name, r.Verdict, verdict, got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: class %s %s, want %s", name, k, got[k], v)
		}
	}
	if len(got) != 13 {
		t.Errorf("%s: %d classes: %v", name, len(got), got)
	}
	for _, argv := range h.commands {
		if !readOnlyArgv(argv) {
			t.Errorf("%s: ran a command outside the read set: %q", name, argv)
		}
	}
	if len(h.writes) != 0 {
		t.Errorf("%s: wrote %v", name, h.writes)
	}
}

func TestAbsenceFullCreateAndFullCleanup(t *testing.T) {
	checkAbsence(t, "restricted create", fullCreate(true), "restricted_ipv4_egress", "full_create", map[string]string{"nft_netns": Created, "network_claim": Created, "cgroup_and_vmm": Created})
	checkAbsence(t, "isolated create", fullCreate(false), "isolated_no_nic", "full_create", map[string]string{"host_veth": NotApplicable, "nft_netns": NotApplicable, "netns": Created})
	checkAbsence(t, "restricted cleanup", fullCleanup(true), "restricted_ipv4_egress", "full_cleanup", map[string]string{"network_claim": Gone, "netns_links": Gone})
	checkAbsence(t, "isolated cleanup", fullCleanup(false), "isolated_no_nic", "full_cleanup", map[string]string{"network_claim": NotApplicable})
}

func TestAbsenceFindsEveryResidue(t *testing.T) {
	n := names(tOWN)
	residue := map[string]func(h *fakeHost){
		"route":             func(h *fakeHost) { h.put(n.Route, "{}") },
		"route_extra":       func(h *fakeHost) { h.put(tWS+"/fleet/"+tOP+".json.tmp", "") },
		"owner_workspace":   func(h *fakeHost) { h.mkdir(n.OwnerDir) },
		"lifecycle_records": func(h *fakeHost) { h.put(n.Stopped, `{"id":"x"}`) },
		"disks_and_jail":    func(h *fakeHost) { h.mkdir(n.JailDir) },
		"ownership_records": func(h *fakeHost) { h.put(n.Receipt, `{"id":"x"}`) },
		"journal_extra":     func(h *fakeHost) { h.put(n.JournalDir+"/"+tOP+".stop-intent.json", `{"id":"x"}`) },
		"ownership_extra":   func(h *fakeHost) { h.put(n.OwnershipDir+"/"+tOP+".containment.json", `{"id":"x"}`) },
		"network_claim": func(h *fakeHost) {
			delete(h.files, n.Claims[".released.json"])
			h.put(n.Claims[".active.json"], `{"id":"x"}`)
		},
		"claim_empty":     func(h *fakeHost) { h.put(n.Claims[".intent.json"], ``) },
		"netns":           func(h *fakeHost) { h.put(n.Netns, ""); h.netLinks[nsLinks] = "[]"; h.netLinks[nsNFT] = noTables },
		"host_veth":       func(h *fakeHost) { h.put(n.HostVeth, "") },
		"nft_host":        func(h *fakeHost) { h.netLinks[hostNFT] = hostTable },
		"cgroup_and_vmm":  func(h *fakeHost) { h.mkdir(n.Cgroup); h.put(n.Cgroup+"/cgroup.procs", "") },
		"vmm_only":        func(h *fakeHost) { h.put("/proc/77/cmdline", "firecracker\x00--id\x00"+tOP) },
		"cp_capacity":     func(h *fakeHost) { h.metrics = busyText },
		"cp_unavailable":  func(h *fakeHost) { h.metrics = "" },
		"nft_unavailable": func(h *fakeHost) { delete(h.netLinks, hostNFT) },
	}
	for name, add := range residue {
		h := fullCleanup(true)
		add(h)
		r, e := Absence(h, absenceRequest("restricted_ipv4_egress"))
		if e != nil || r.Verdict != Mixed {
			t.Errorf("%s: verdict %s err %v classes %v", name, r.Verdict, e, classes(r))
		}
	}
}

func TestAbsenceFullCreateNeedsEveryObject(t *testing.T) {
	n := names(tOWN)
	missing := map[string]func(h *fakeHost){
		// #705: the namespace's arp table is part of the restricted create.
		"arp table": func(h *fakeHost) { h.netLinks[nsNFT] = strings.Replace(tableJSON, `"arp"`, `"ip"`, 1) },
		"inet table": func(h *fakeHost) {
			h.netLinks[nsNFT] = strings.Replace(tableJSON, `"family":"inet"`, `"family":"ip6"`, 1)
		},
		"host table":  func(h *fakeHost) { h.netLinks[hostNFT] = noTables },
		"tap":         func(h *fakeHost) { h.netLinks[nsLinks] = `[{"ifname":"acpi0123456789"}]` },
		"veth":        func(h *fakeHost) { delete(h.files, n.HostVeth) },
		"vmm":         func(h *fakeHost) { delete(h.files, "/proc/4242/cmdline") },
		"vmm escaped": func(h *fakeHost) { h.put(n.Cgroup+"/cgroup.procs", "") },
		"started":     func(h *fakeHost) { delete(h.files, n.Started) },
		"launched":    func(h *fakeHost) { delete(h.files, n.Launched) },
		"jail":        func(h *fakeHost) { delete(h.dirs, n.JailDir) },
		"released":    func(h *fakeHost) { h.put(n.Claims[".released.json"], `{"id":"x"}`) },
		"stopped":     func(h *fakeHost) { h.put(n.Stopped, `{"id":"x"}`) },
		"stop intent": func(h *fakeHost) { h.put(n.JournalDir+"/"+tOP+".stop-intent.json", `{"id":"x"}`) },
		"mode differs": func(h *fakeHost) {
			h.put(n.Route, `{"owner":"`+tOWN+`","operation_id":"`+tOP+`","network_mode":"isolated_no_nic"}`)
		},
		"capacity c0": func(h *fakeHost) { h.metrics = c0Text },
	}
	for name, drop := range missing {
		h := fullCreate(true)
		drop(h)
		r, e := Absence(h, absenceRequest("restricted_ipv4_egress"))
		if e != nil || r.Verdict != Mixed {
			t.Errorf("%s: verdict %s err %v classes %v", name, r.Verdict, e, classes(r))
		}
	}
	h := fullCreate(false)
	h.put(n.HostVeth, "")
	if r, _ := Absence(h, absenceRequest("isolated_no_nic")); r.Verdict != Mixed {
		t.Errorf("isolated create with a veth: %s", r.Verdict)
	}
}

func TestAbsenceWithoutC0IsNeverAVerdict(t *testing.T) {
	q := absenceRequest("isolated_no_nic")
	q.C0 = nil
	r, e := Absence(fullCleanup(false), q)
	if e != nil || r.Verdict != Mixed || classes(r)["cp_capacity"] != NotChecked {
		t.Fatalf("%s %v %v", r.Verdict, e, classes(r))
	}
}

func TestAbsenceRefusesHostileInput(t *testing.T) {
	for _, q := range []AbsenceRequest{
		{Operation: tOP, Owner: tOWN, NetworkMode: "bridge", Workspace: tWS},
		{Operation: tOP, Owner: "", NetworkMode: "isolated_no_nic", Workspace: tWS},
		{Operation: "../" + tOP[3:], Owner: tOWN, NetworkMode: "isolated_no_nic", Workspace: tWS},
	} {
		if _, e := Absence(fullCleanup(false), q); e == nil {
			t.Errorf("accepted %+v", q)
		}
	}
	h := fullCleanup(false)
	h.hostile[names(tOWN).OwnerDir] = true
	if r, _ := Absence(h, absenceRequest("isolated_no_nic")); r.Verdict != Mixed {
		t.Errorf("hostile owner dir: %s", r.Verdict)
	}
}

func TestReadOnlyArgvIsClosed(t *testing.T) {
	for _, a := range [][]string{
		{NFTBinary, "flush", "ruleset"},
		{NFTBinary, "-j", "list", "ruleset"},
		{IPBinary, "netns", "delete", "ac-persistent-" + tOP},
		{IPBinary, "-n", "ac-persistent-../x", "-j", "link", "show"},
		{IPBinary, "netns", "exec", "ac-persistent-" + tOP, "/bin/sh", "-c", "x", "y"},
		{SystemctlBinary, "kill", HelperUnit},
	} {
		if readOnlyArgv(a) {
			t.Errorf("accepted %q", a)
		}
	}
}

func TestReservedCapacity(t *testing.T) {
	m, e := ReservedCapacity(busyText)
	if e != nil || m["vcpu"] != 2 || m["memory_mib"] != 1024 || len(m) != 2 {
		t.Fatalf("%v %v", m, e)
	}
	for _, bad := range []string{"", "agents_cloud_capacity_reserved{resource=\"vcpu\"} x\n", "agents_cloud_capacity_reserved{resource=\"\"} 1\n"} {
		if _, e := ReservedCapacity(bad); e == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
