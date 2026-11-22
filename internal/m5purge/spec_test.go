package m5purge

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/m3teardown"
)

// TestSecretsTable pins the reviewed allowlist, written out.
func TestSecretsTable(t *testing.T) {
	defer m3teardown.Use(m3teardown.Current)
	m3teardown.Use(MA.Install)
	type row struct{ class, source, name, owners string }
	var got []row
	for _, s := range Secrets() {
		n := s.Rel
		if n == "" {
			n = "re:" + s.Pattern
		}
		var o []string
		for _, x := range s.Owners {
			o = append(o, string(x))
		}
		got = append(got, row{s.Class, s.Source, n, strings.Join(o, ",")})
	}
	ws := `(?:workspace|abandoned-[a-z0-9-]+)/(?:[^/]+/)*`
	want := []row{
		{"database-url", "/etc/agents-cloud", "private/database-url", "control_plane_account"},
		{"server-tls-key", "/etc/agents-cloud", "private/server-key.pem", "control_plane_account"},
		{"node-issuer-key", "/etc/agents-cloud", "private/node-ca/ca-key.pem", "control_plane_account"},
		{"execution-signing-key", "/etc/agents-cloud", "private/execution.key", "control_plane_account"},
		{"bootstrap-token", "/etc/agents-cloud", "private/bootstrap.token", "control_plane_account"},
		{"server-ca-key", "/var/lib/agents-cloud-m5-ca", "ca-key.pem", "root"},
		{"enrollment-ticket", "/etc/agents-cloud-input", "ticket", "root"},
		{"enrollment-ticket", "/etc/agents-cloud-services", "ticket", "root"},
		{"publication-credentials", "/etc/agents-cloud-services", "publication-credentials.json", "root"},
		{"node-identity", "lab-fs", "service-agent/identity.json", "node_account"},
		{"node-identity", "lab-fs", `re:service-agent/\.identity-[0-9]+`, "node_account"},
		{"node-certificate-recovery", "lab-fs", "service-agent/certificate-recovery.json", "node_account"},
		{"node-certificate-recovery", "lab-fs", `re:service-agent/certificate-recovery-[0-9a-f]{64}\.json`, "node_account"},
		{"node-certificate-recovery", "lab-fs", `re:service-agent/\.certificate-recovery-[0-9]+`, "node_account"},
		{"guest-memory-image", "lab-fs", `re:` + ws + `(?:memory\.bin|checkpoint-[0-9a-f]{32}-memory\.bin|checkpoint-memory\.bin)`, "helper,root,jail_runtime"},
		{"guest-disk-image", "lab-fs", `re:` + ws + `(?:root|data)\.ext4`, "helper,root,jail_runtime"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("secrets table\n got %v\nwant %v", got, want)
	}
	for _, s := range Secrets() {
		required := s.Class != "publication-credentials" && s.Rel != "" && s.Rel != "service-agent/certificate-recovery.json"
		if s.Required != required {
			t.Fatalf("required flag of %s/%s", s.Source, s.Rel)
		}
		if s.ReadOnlyOK != (s.Class == "guest-memory-image") {
			t.Fatalf("read-only flag of %s", s.Class)
		}
	}
}

func TestSecretMatchIsWholePath(t *testing.T) {
	defer m3teardown.Use(m3teardown.Current)
	m3teardown.Use(MA.Install)
	by := map[string][]Secret{}
	for _, s := range Secrets() {
		by[s.Class] = append(by[s.Class], s)
	}
	hit := func(class, rel string) bool {
		for _, s := range by[class] {
			if s.match(rel) {
				return true
			}
		}
		return false
	}
	h := strings.Repeat("0", 64)
	c := strings.Repeat("a", 32)
	for _, tc := range []struct {
		class, rel string
		want       bool
	}{
		{"node-identity", "service-agent/identity.json", true},
		{"node-identity", "service-agent/.identity-1", true},
		{"node-identity", "service-agent/.identity-", false},
		{"node-identity", "service-agent/.identity-1x", false},
		{"node-identity", "service-agent/sub/.identity-1", false},
		{"node-identity", "x/service-agent/.identity-1", false},
		{"node-certificate-recovery", "x/service-agent/.certificate-recovery-1", false},
		{"guest-memory-image", "x/workspace/a/memory.bin", false},
		{"guest-memory-image", "notworkspace/a/memory.bin", false},
		{"guest-disk-image", "lab/abandoned-x/root.ext4", false},
		{"node-identity", "x/service-agent/identity.json", false},
		{"node-identity", "identity.json", false},
		{"node-identity", "service-agent/identity.json.bak", false},
		{"node-certificate-recovery", "service-agent/.certificate-recovery-123", true},
		{"node-certificate-recovery", "service-agent/.certificate-recovery-", false},
		{"node-certificate-recovery", "service-agent/.certificate-recovery-1.json", false},
		{"node-certificate-recovery", "service-agent/certificate-recovery-" + h + ".json", true},
		{"node-certificate-recovery", "service-agent/certificate-recovery-" + strings.ToUpper(strings.Repeat("a", 64)) + ".json", false},
		{"node-certificate-recovery", "service-agent/certificate-recovery-" + h[:63] + ".json", false},
		{"node-certificate-recovery", "service-agent/certificate-recovery-" + h + ".jsonx", false},
		{"guest-memory-image", "workspace/fleet/" + c + "/checkpoint-captures/" + c + "/memory.bin", true},
		{"guest-memory-image", "workspace/fleet/" + c + "/checkpoint-artifacts/.checkpoint-stage-" + c + "/memory.bin", true},
		{"guest-memory-image", "workspace/fleet/" + c + "/persistent-disks/" + c + "/jails/firecracker/" + c + "/root/checkpoint-" + c + "-memory.bin", true},
		{"guest-memory-image", "workspace/x/checkpoint-memory.bin", true},
		{"guest-memory-image", "abandoned-w3c-f4/fleet/" + c + "/checkpoint-captures/" + c + "/memory.bin", true},
		{"guest-memory-image", "workspace/memory.bin", true},
		{"guest-memory-image", "memory.bin", false},
		{"guest-memory-image", "service-agent/memory.bin", false},
		{"guest-memory-image", "workspace/x/memory.bin.sha256", false},
		{"guest-memory-image", "workspace/x/state.bin", false},
		{"guest-memory-image", "workspace/x/checkpoint-ABC-memory.bin", false},
		{"guest-disk-image", "workspace/fleet/" + c + "/root.ext4", true},
		{"guest-disk-image", "abandoned-w3c-f4/fleet/" + c + "/x/data.ext4", true},
		{"guest-disk-image", "linux-images/candidate-aXSTmFd4/root.ext4", false},
		{"guest-disk-image", "workspace/x/root.ext4.partial", false},
		{"guest-disk-image", "workspace/x/swap.ext4", false},
		{"guest-disk-image", "Abandoned-x/root.ext4", false},
	} {
		if got := hit(tc.class, tc.rel); got != tc.want {
			t.Fatalf("%s %q: %v", tc.class, tc.rel, got)
		}
	}
	for rel, want := range map[string]bool{
		"service-agent/guest-execs/x.json":           true,
		"service-agent/guest-files/x.json":           true,
		"service-agent/guest-execs/sub/x.json":       false,
		"workspace/fleet/x/guest-exec/y.result.json": true,
		"abandoned-w3c-f4/fleet/x/state.bin":         true,
		"workspace/state.bin":                        true,
		"service-agent/state.bin":                    false,
		"workspace/x/state.bin.old":                  false,
	} {
		if keptGuestData.MatchString(rel) != want {
			t.Fatalf("kept guest data %q: %v", rel, !want)
		}
	}
	for rel, want := range map[string]bool{"a/identity.json.bak": true, "a/old-ticket": true, "a/authorized_keys": false, "a/m5-forward.pub": false,
		"a/server.pem": false, "a/session.json": true, "a/node.json": false} {
		if secretLikeFile(rel) != want {
			t.Fatalf("secret-like %q: %v", rel, !want)
		}
	}
}

// TestMABindingIsTheReport: the M-A binding is r4's abandon installation and
// the values of the M-A report and receipt, written out; its archive targets
// are exactly r4's abandon allowlist.
func TestMABindingIsTheReport(t *testing.T) {
	defer m3teardown.Use(m3teardown.Current)
	if err := MA.bind(); err != nil {
		t.Fatal(err)
	}
	if MA.Install != m3teardown.InstallM5W3cAbandon || MA.Archive() != "m5-20261120" || MA.Abandon != "w3c-f4" {
		t.Fatal("M-A is not r4's abandon installation")
	}
	for got, want := range map[string]string{
		MA.ManifestSHA256:      "5f12c26f93f05c932301bbd7f96e4459fee637c4df14c338ac2ae592fef4e6ec",
		MA.DumpSHA256:          "e2b3a39de255f359da8a130cb7779ffa29f3bbf95f5c96bd1bb83b31ea4279ff",
		MA.JournalSHA256:       "bc7cae92c06460fd13f0dddedc7227f972794414c1a0e8b3a07c2a140a2c7a1e",
		MA.LabArchive.SHA256:   "61136b71e6543f23e729b85c31a98bc3b4d9a5c21cd0b3b6c3dd1321cc44017a",
		MA.ReceiptSHA256:       "daf16f1fc797364b90bb222ecab7c455bfc94f0cb133d3cf598b7152fa8ae066",
		MA.TeardownState():     "/opt/agents-cloud-lab/m5-teardown-20261120/state",
		MA.StateDir():          "/opt/agents-cloud-lab/m5-purge-m5-20261120/state",
		m3teardown.RuntimeRoot: "/var/lib/agents-cloud/m5-desktop-runtime",
	} {
		if got != want {
			t.Fatalf("binding %q, want %q", got, want)
		}
	}
	if MA.LabArchive.Files != 844 || MA.LabArchive.Dirs != 51 || MA.LabArchive.Bytes != 61589896 {
		t.Fatalf("lab archive %+v", MA.LabArchive)
	}
	targets := map[string]bool{}
	for _, s := range m3teardown.Allowlist() {
		targets[s.Target] = true
		if !strings.HasPrefix(s.Target, "/") || filepathDir(s.Target) == AnchorsOf(MA.Archive())[3] {
			t.Fatalf("an r4 entry is archived in the data anchor: %s", s.Target)
		}
	}
	// The 19 receipt targets (the node mount target is optional and was present).
	if len(targets) != 19 || len(MA.Archived) != 19 {
		t.Fatalf("%d targets, %d bound", len(targets), len(MA.Archived))
	}
	for target := range MA.Archived {
		if !targets[target] {
			t.Fatalf("bound target %s is not in r4's allowlist", target)
		}
	}
	if !reflect.DeepEqual(m3teardown.Anchors, AnchorsOf(MA.Archive())) {
		t.Fatal("anchors")
	}
	// Every secret's source is an archived tree or the lab copy.
	sources := map[string]bool{LabSource: true}
	for _, s := range m3teardown.Allowlist() {
		sources[s.Source] = true
	}
	for _, s := range Secrets() {
		if !sources[s.Source] {
			t.Fatalf("secret source %s is not archived", s.Source)
		}
	}
	// The abandoned owner and quarantine the lab classes and skip checks use.
	if a := MA.Install.M5.Abandon; a.Quarantine != "abandoned-w3c-f4" || a.Owner != "a65ea46dedfccf296f11b17457b31699" {
		t.Fatalf("abandon %+v", a)
	}
}

func filepathDir(p string) string { return p[:strings.LastIndex(p, "/")] }

func TestTeardownsAndLookup(t *testing.T) {
	if t1, err := Lookup("m-a"); err != nil || t1 != MA {
		t.Fatal("m-a")
	}
	if t2, err := Lookup("w6"); err != nil || t2 != W6 {
		t.Fatal("w6")
	}
	if _, err := Lookup("m3"); err == nil {
		t.Fatal("unknown teardown accepted")
	}
	if err := W6.check(); err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("W6: %v", err)
	}
	if err := MA.check(); err != nil {
		t.Fatal(err)
	}
	// The abandon name must be the installation's abandon shape, both ways.
	for _, name := range []string{"", "other"} {
		td := *MA
		td.Abandon = name
		if err := td.check(); err == nil || !strings.Contains(err.Error(), "abandon binding") {
			t.Fatalf("abandon %q: %v", name, err)
		}
	}
	td := *W6
	td.Pending, td.Install, td.Abandon = nil, MA.Install, "w3c-f4"
	if err := td.check(); err == nil {
		t.Fatal("a binding without values accepted")
	}
	seen := map[string]bool{}
	for _, td := range Teardowns {
		if seen[td.Name] {
			t.Fatalf("duplicate teardown %s", td.Name)
		}
		seen[td.Name] = true
	}
	// A filled W6 must bind another archive than M-A's (anchors and stage).
	if W6.Install != nil && W6.Archive() == MA.Archive() {
		t.Fatal("W6 binds M-A's archive")
	}
	if got := AnchorsOf("x"); !reflect.DeepEqual(got, []string{"/etc/.agents-cloud-recovery-x", "/opt/.agents-cloud-recovery-x", "/var/lib/.agents-cloud-recovery-x", "/var/lib/agents-cloud/.recovery-x"}) {
		t.Fatalf("anchors %v", got)
	}
	// r4's own anchor naming.
	defer m3teardown.Use(m3teardown.Current)
	m3teardown.Use(m3teardown.InstallM520261120)
	if !reflect.DeepEqual(m3teardown.Anchors, AnchorsOf(m3teardown.InstallM520261120.Name)) {
		t.Fatal("anchors differ from r4's")
	}
}

func TestPrintAllowlistW6(t *testing.T) {
	var b bytes.Buffer
	PrintAllowlist(&b, W6)
	if !strings.Contains(b.String(), "pending") || strings.Contains(b.String(), "remove:") {
		t.Fatal(b.String())
	}
}
