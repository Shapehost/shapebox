package d03teardown

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// The production pins must stay the values recorded in the retained-d03
// recovery reports; tests only override them inside a fixture's lifetime.
func TestProductionPins(t *testing.T) {
	want := map[string]string{
		"node unit":       "9db2e0807783be96573db85807dfe8cd4dfcde21f695b2eb3883e566517b7218",
		"network unit":    "a242f3f3343e59e71e8a9be9fbf1a81b1995b54dd3215b09991d610d17c4b7ea",
		"recovery helper": "845caf6f041c5865d1875018e5b58eca51163a30c4f2b7c70d31acfaa4d93a1d",
		"original helper": "27e54106279654e3558a2dbe5f75c8dee68ceb801d1b09b8b28487d606d3a2cb",
		"helper exe":      "3193d51cfb645ba2ce66cb07f900b6d3fb108e9f40fecae18ef811fdb35c691c",
		"helper config":   "2fd0d38255e1d7d24bb572a1a5d7ee74ba1a058e24a78a05da0946a53dc7030f",
		"vmctl":           "6afd6a7f1e61006a4e7d0132bb704836ce84a83ef83f64f50c727cefa6f51b0c",
		"control plane":   "6a500c2cda797cb1804c2634d5d57ab1c28013cb8a65d07f200ec60d55d7cea0",
		"terminal":        "1c9e9c26793dfca2529a1bc451d4d0634946d04d0593eec55413a994828a03b0",
		"release":         "db7d114c610465525c597ca1a9a5f72e77ad095fa36d73bdfc07485ead180580",
		"failed report":   "8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a",
		"backup dump":     "c3136301395ae547524c52a1a8bd51af064da6fe8c10bc79df13d5b0155eeb1e",
		"typed receipts":  "ce4c1483c4b2e0247a154db5f1b95f92efb1a9b66d0113ff9391180998fb7cdb",
	}
	got := map[string]string{
		"node unit": NodeUnitSHA256, "network unit": NetworkUnitSHA256, "recovery helper": RecoveryHelperUnitSHA256,
		"original helper": OriginalHelperUnitSHA256, "helper exe": HelperExeSHA256, "helper config": HelperConfigSHA256,
		"vmctl": VMCTLSHA256, "control plane": ControlPlaneSHA256, "terminal": FailedTerminalExeSHA256, "release": ReleaseSHA256,
		"failed report": FailedReportSHA256, "backup dump": BackupDumpSHA256, "typed receipts": TypedReceiptsSHA256,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("production pins changed: %v", got)
	}
	if BootID != "d7a1d856-0f6c-4926-9782-064907e41b68" || VMUUID != "cb9d447f-5fc1-4e42-9358-4db0d7925d83" || HelperPID != 19789 || HelperStartTicks != 2000812 || RunID != "service-split-3577d3e36f91" {
		t.Fatal("identity pins changed")
	}
}

func TestParseAccount(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nagents-cloud:x:61002:61002::/nonexistent:/usr/sbin/nologin\n"
	group := "root:x:0:\nagents-cloud:x:61002:\n"
	a, err := parseAccount(passwd, group)
	if err != nil || !reflect.DeepEqual(a, expectedAccount()) {
		t.Fatalf("%v %+v", err, a)
	}
	conflict, _ := parseAccount(passwd+"other:x:61002:100::/home/o:/bin/sh\n", group)
	if reflect.DeepEqual(conflict, expectedAccount()) {
		t.Fatal("numeric uid conflict hidden")
	}
	primary, _ := parseAccount(passwd+"other:x:1000:61002::/home/o:/bin/sh\n", group)
	if reflect.DeepEqual(primary, expectedAccount()) {
		t.Fatal("other primary-group user hidden")
	}
	member, _ := parseAccount(passwd, "agents-cloud:x:61002:ubuntu\n")
	if reflect.DeepEqual(member, expectedAccount()) {
		t.Fatal("supplementary member hidden")
	}
	if _, err = parseAccount(passwd+passwd, group); err == nil {
		t.Fatal("duplicate user accepted")
	}
	if _, err = parseAccount("broken\n", group); err == nil {
		t.Fatal("malformed passwd accepted")
	}
	gone, err := parseAccount("root:x:0:0:root:/root:/bin/bash\n", "root:x:0:\n")
	if err != nil || !gone.absent() {
		t.Fatal("absent account not recognized")
	}
}

func parentJSON(t *testing.T, mutate func(map[string]any)) []byte {
	v := map[string]any{
		"observed_at":            "2026-11-17T15:59:20.480398+00:00",
		"containers":             []string{"0f739e0882b5 askio-p1-capacity-redis", "c6e1375563f6 ffmail-lab-localstack"},
		"services":               []string{"docker.service", "libvirtd.service", "ssh.service"},
		"firewall_sha256":        strings.Repeat("2", 64),
		"firewall_normalization": "iptables-save and ip6tables-save; comments removed; counters replaced; v1",
		"vm_uuid":                ParentQuarantinedVMUUID,
	}
	if mutate != nil {
		mutate(v)
	}
	b, _ := json.Marshal(v)
	return b
}

func TestCompareParent(t *testing.T) {
	before := parentJSON(t, nil)
	later := func(m map[string]any) { m["observed_at"] = "2026-11-17T17:00:00+00:00" }
	c, err := CompareParent(before, parentJSON(t, later))
	if err != nil || !c.Equal {
		t.Fatal(err)
	}
	cases := map[string]func(map[string]any){
		"container added": func(m map[string]any) {
			later(m)
			m["containers"] = []string{"0f739e0882b5 askio-p1-capacity-redis", "1 new", "c6e1375563f6 ffmail-lab-localstack"}
		},
		"service stopped":  func(m map[string]any) { later(m); m["services"] = []string{"docker.service", "ssh.service"} },
		"firewall changed": func(m map[string]any) { later(m); m["firewall_sha256"] = strings.Repeat("3", 64) },
		"other vm":         func(m map[string]any) { later(m); m["vm_uuid"] = VMUUID },
		"not later":        func(m map[string]any) {},
		"unknown field":    func(m map[string]any) { later(m); m["extra"] = 1 },
		"unsorted": func(m map[string]any) {
			later(m)
			m["services"] = []string{"ssh.service", "docker.service", "libvirtd.service"}
		},
	}
	for name, mutate := range cases {
		if c, err := CompareParent(before, parentJSON(t, mutate)); err == nil || c.Equal {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestParseUnitShow(t *testing.T) {
	base := "LoadState=loaded\nActiveState=active\nSubState=exited\nMainPID=0\nFragmentPath=/etc/systemd/system/agents-cloud-network.service\nDropInPaths=\nRestart=no\nNeedDaemonReload=no\n"
	u, err := parseUnitShow([]byte(base), unitProps)
	if err != nil || u.ExecStop != "" || u.ActiveState != "active" || u.DropInPaths != "" {
		t.Fatal("omitted empty ExecStop not accepted as none", err, u)
	}
	u, err = parseUnitShow([]byte(base+"ExecStop={ path=/bin/true ; argv[]=/bin/true }\n"), unitProps)
	if err != nil || u.ExecStop == "" {
		t.Fatal("present ExecStop hidden", err)
	}
	all := append(append([]string(nil), unitProps...), couplingProps...)
	u, err = parseUnitShow([]byte(base+"RequiredBy=agents-cloud-node.service ssh.service\nBoundBy=\nOnFailure=x.service\n"), all)
	if err != nil || !reflect.DeepEqual(u.Coupled, []string{"OnFailure:x.service", "RequiredBy:agents-cloud-node.service", "RequiredBy:ssh.service"}) || stopIsolated(u) {
		t.Fatal("stop coupling not parsed", err, u.Coupled)
	}
	u, err = parseUnitShow([]byte(base+"RequiredBy=agents-cloud-node.service\nConsistsOf=agents-cloud-helper.service\n"), all)
	if err != nil || len(u.Coupled) != 2 || !stopIsolated(u) {
		t.Fatal("installation-only coupling refused", err, u.Coupled)
	}
	if u, err = parseUnitShow([]byte(base), all); err != nil || len(u.Coupled) != 0 || !stopIsolated(u) {
		t.Fatal("omitted empty coupling lists not accepted as none", err)
	}
	for name, raw := range map[string]string{
		"missing drop-ins":  strings.Replace(base, "DropInPaths=\n", "", 1),
		"duplicate":         base + "MainPID=4\n",
		"two stop commands": base + "ExecStop={ a }\nExecStop={ b }\n",
		"bad pid":           strings.Replace(base, "MainPID=0", "MainPID=x", 1),
		"no separator":      base + "garbage\n",
	} {
		if _, err = parseUnitShow([]byte(raw), unitProps); err == nil {
			t.Fatal(name, "accepted")
		}
	}
}
