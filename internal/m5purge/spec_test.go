package m5purge

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/m3teardown"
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

// TestMBBindingIsTheReport: the M-B binding is r4's W5 abandon installation
// and the values of the M-B attempt-3 receipt (evidence
// m5-lab02-mb3-20261123/apply/output.txt line 3) and report, written out;
// its archive targets are exactly r4's W5 abandon allowlist (M-A's 19 plus
// the handoff stage), and its exact rows are the receipt's lab archive
// exceptions and the nine secrets of the reviewed shape.
func TestMBBindingIsTheReport(t *testing.T) {
	defer m3teardown.Use(m3teardown.Current)
	if err := MB.bind(); err != nil {
		t.Fatal(err)
	}
	if MB.Install != m3teardown.InstallM5W5Abandon || MB.Archive() != "m5-20261122" || MB.Abandon != "w5-i2" || MB.Report != "docs/reports/m5-lab02-mb3-2026-11-23.md" {
		t.Fatal("M-B is not r4's W5 abandon installation")
	}
	for got, want := range map[string]string{
		MB.ManifestSHA256:      "1c0565c64fce208c82e91f62d5e694fc80f370e4accff72c40083bd604302509",
		MB.ReceiptSHA256:       "c510f2919b9093b99abb82f1719450fb0c24ce346cb86281d222f7bf91103ba8",
		MB.JournalSHA256:       "13529c17ff155da75e9899393c57c611ab845cfa912f009efde604b11312bff8",
		MB.DumpSHA256:          "dbadec56ed4be0eebdebc427405ae811eaf778bbe4e0e5fe8a1ef95c0c5941db",
		MB.LabArchive.SHA256:   "97a415ff685ac74c70973e1321173744d7e4f1b24287274db9c7a22dff9b58db",
		MB.TeardownState():     "/opt/agents-cloud-lab/m5-teardown-20261122/state",
		MB.StateDir():          "/opt/agents-cloud-lab/m5-purge-m5-20261122/state",
		m3teardown.RuntimeRoot: "/var/lib/agents-cloud/m5-desktop-runtime",
	} {
		if got != want {
			t.Fatalf("binding %q, want %q", got, want)
		}
	}
	if MB.LabArchive.Files != 561 || MB.LabArchive.Dirs != 41 || MB.LabArchive.Bytes != 60389553 {
		t.Fatalf("lab archive %+v", MB.LabArchive)
	}
	targets := map[string]string{}
	for _, s := range m3teardown.Allowlist() {
		targets[s.Target] = s.Source
		if filepathDir(s.Target) == AnchorsOf(MB.Archive())[3] {
			t.Fatalf("an r4 entry is archived in the data anchor: %s", s.Target)
		}
	}
	if len(targets) != 20 || len(MB.Archived) != 20 {
		t.Fatalf("%d targets, %d bound", len(targets), len(MB.Archived))
	}
	for target := range MB.Archived {
		if _, ok := targets[target]; !ok {
			t.Fatalf("bound target %s is not in r4's allowlist", target)
		}
	}
	// The one target M-A did not have: the W4 handoff stage.
	if src := targets["/opt/.agents-cloud-recovery-m5-20261122/handoff-stage"]; src != "/opt/agents-cloud-lab/m5-handoff-407fc408-20261122" ||
		MB.Archived["/opt/.agents-cloud-recovery-m5-20261122/handoff-stage"] != "017a41d3fd94f2542910b0483f7d6fb89ccef72fdbe40777b7fca909597e4cc0" {
		t.Fatalf("handoff stage %q", src)
	}
	if !reflect.DeepEqual(m3teardown.Anchors, AnchorsOf(MB.Archive())) {
		t.Fatal("anchors")
	}
	a := MB.Install.M5.Abandon
	if a.Quarantine != "abandoned-w5-i2" || a.Owner != "ccd2c3b795065d4e6451f4b39a2eea8e" || a.Checkpoint != "c7fdb7962ba19753bab256c40b70fb46" || a.DeadNode == nil {
		t.Fatalf("abandon %+v", a)
	}
	x := MB.Exact
	if x == nil {
		t.Fatal("M-B has no exact binding")
	}
	// verified_not_copied: the owner's eight guest images below the
	// quarantine (the three artifacts twice, the jail's two disks) and the
	// pinned candidate's two, each with the checkpoint manifest's digest.
	o := a.Quarantine + "/fleet/" + a.Owner
	jail := o + "/persistent-disks/" + a.Owner + "/jails/firecracker/" + a.Owner + "/root"
	want := map[string]string{
		jail + "/root.ext4": a.Artifacts["root.ext4"].SHA256, jail + "/data.ext4": a.Artifacts["data.ext4"].SHA256,
		"linux-images/" + MB.Install.M5.CandidateName + "/root.ext4": "5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521",
		"linux-images/" + MB.Install.M5.CandidateName + "/data.ext4": "93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17",
	}
	for _, dir := range []string{"checkpoint-artifacts", "checkpoint-captures"} {
		for name, art := range a.Artifacts {
			want[o+"/"+dir+"/"+a.Checkpoint+"/"+name] = art.SHA256
		}
	}
	if !reflect.DeepEqual(x.VerifiedInPlace, want) || MB.Install.M5.CandidateName != "candidate-aXSTmFd4" {
		t.Fatalf("verified in place %v, want %v", x.VerifiedInPlace, want)
	}
	// special_files_not_copied: the stopped jail's six entries, in r4's order.
	var specials []string
	for _, sp := range x.SpecialFiles {
		specials = append(specials, strings.TrimPrefix(sp.Path, jail+"/")+" "+sp.Kind)
		if sp.UID != 200000 || sp.GID != 200000 || sp.Links != 1 || sp.Size != 0 || !strings.HasPrefix(sp.Path, jail+"/") {
			t.Fatalf("special file %+v", sp)
		}
	}
	if !reflect.DeepEqual(specials, []string{"api.socket unix_socket", "dev/kvm char_device", "dev/net/tun char_device", "dev/urandom char_device",
		"dev/userfaultfd char_device", "vsock.sock unix_socket"}) {
		t.Fatalf("special files %v", specials)
	}
	// Each entry's mode, device numbers and lab identity, as the receipt
	// records them (M-B report, special_files_not_copied).
	for i, want := range []struct {
		mode         uint32
		major, minor uint32
		inode        uint64
	}{{0o700, 0, 0, 100663443}, {0o600, 10, 232, 67240078}, {0o600, 10, 200, 100663441}, {0o600, 1, 9, 67240079}, {0o600, 10, 257, 67240080}, {0o700, 0, 0, 100663444}} {
		sp := x.SpecialFiles[i]
		if sp.Mode != want.mode || sp.Major != want.major || sp.Minor != want.minor || sp.Inode != want.inode || sp.Device != 1793 {
			t.Fatalf("special file %d %+v", i, sp)
		}
	}
	// The removals: the nine required secrets of the M-A shape at the M-B
	// anchors, and nothing optional (no certificate recovery, no interrupted
	// identity write, every guest image verified in place, no publication
	// credentials); no kept secret-like name.
	etc, varlib, data := AnchorsOf(MB.Archive())[0], AnchorsOf(MB.Archive())[2], AnchorsOf(MB.Archive())[3]+"/"+labFS
	wantRemovals := map[string]string{
		etc + "/services-configuration/ticket":                          "enrollment-ticket",
		etc + "/input-configuration/ticket":                             "enrollment-ticket",
		etc + "/control-plane-configuration/private/bootstrap.token":    "bootstrap-token",
		etc + "/control-plane-configuration/private/database-url":       "database-url",
		etc + "/control-plane-configuration/private/execution.key":      "execution-signing-key",
		etc + "/control-plane-configuration/private/node-ca/ca-key.pem": "node-issuer-key",
		etc + "/control-plane-configuration/private/server-key.pem":     "server-tls-key",
		varlib + "/server-ca/ca-key.pem":                                "server-ca-key",
		data + "/service-agent/identity.json":                           "node-identity",
	}
	if !reflect.DeepEqual(x.Removals, wantRemovals) || x.KeptSecretLike == nil || len(x.KeptSecretLike) != 0 {
		t.Fatalf("removals %v kept %v", x.Removals, x.KeptSecretLike)
	}
	// Every required class is in the set, and every entry is a required row.
	for _, s := range Secrets() {
		if !s.Required {
			continue
		}
		hit := false
		for p, c := range x.Removals {
			hit = hit || (c == s.Class && strings.HasSuffix(p, "/"+s.Rel))
		}
		if !hit {
			t.Fatalf("required %s/%s not bound", s.Class, s.Rel)
		}
	}
	// M-A and M-B bind different archives, stages and teardown states.
	if MA.Archive() == MB.Archive() || MA.StateDir() == MB.StateDir() || MA.TeardownState() == MB.TeardownState() {
		t.Fatal("M-B binds M-A's archive")
	}
}

// TestMCBindingIsTheReport: the M-C binding is r4's w3pp-e4-cold abandon
// installation on its accept-loss route and the values of the MC-R r4
// receipt (evidence m5-lab02-mc-20261130-cold-r4/apply/output.txt line 3 =
// receipt.json) and report, written out; its archive targets are exactly
// r4's allowlist for that installation (17, none in the data anchor), it
// binds no lab archive, and its exact rows are the eight required secrets
// archived outside the image.
func TestMCBindingIsTheReport(t *testing.T) {
	defer m3teardown.Use(m3teardown.Current)
	if err := MC.bind(); err != nil {
		t.Fatal(err)
	}
	if MC.Install != m3teardown.InstallM5W3ppColdAbandon || MC.Archive() != "m5-20261127" || MC.Abandon != "w3pp-e4-cold" || MC.Report != "docs/reports/m5-lab02-mc-2026-11-28.md" {
		t.Fatal("M-C is not r4's w3pp-e4-cold abandon installation")
	}
	if a := MC.Install.M5.Abandon; a.Cold == nil || !a.Cold.AcceptLoss || !acceptLoss(MC.Install) {
		t.Fatal("M-C's installation is not the accept-loss route")
	}
	// The attach route's record is never bound.
	if acceptLoss(m3teardown.InstallM5W3ppColdAttachAbandon) {
		t.Fatal("the attach record is the accept-loss form")
	}
	for got, want := range map[string]string{
		MC.ManifestSHA256:      "6eb82ab6d99d91d82632176b05bdfc157e59f17ede0fbaf621ca5a3c0ca3e169",
		MC.ReceiptSHA256:       "54dece84e0d54df5622f309f59bb135faf4ed589ca22fb8469aa752157a4b821",
		MC.JournalSHA256:       "690b69ea714da16000f0c701103e0b81d29aa2d2dd20d257defac3e92e2a4134",
		MC.DumpSHA256:          "ba92ed3ca1e70346b456f1a68e4f2fb80183acac23e0980ae0597f4c458a356b",
		MC.Loss.Image:          "/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs",
		MC.Loss.DecisionSHA256: "689a63ccef878fecfcadfd6a852661efd22619483d953be7e062eb5d54808bf8",
		MC.Loss.BootID:         "c1613882-bc6d-4db9-8b52-352ee9565fe3",
		MC.Loss.HelperClose:    "never-started-after-reboot",
		MC.TeardownState():     "/opt/agents-cloud-lab/m5-teardown-20261127/state",
		MC.StateDir():          "/opt/agents-cloud-lab/m5-purge-m5-20261127/state",
		m3teardown.RuntimeRoot: "/var/lib/agents-cloud/m5-desktop-runtime",
	} {
		if got != want {
			t.Fatalf("binding %q, want %q", got, want)
		}
	}
	if MC.Loss.Image != MC.Install.M5.Image || !reflect.DeepEqual(MC.Loss.RunSSHDRecreated, []string{"plan"}) ||
		!reflect.DeepEqual(MC.Loss.RunningServicesAdded, []string{"fwupd.service"}) {
		t.Fatalf("loss %+v", MC.Loss)
	}
	if MC.LabArchive != (LabArchive{}) {
		t.Fatalf("lab archive %+v on the accept-loss route", MC.LabArchive)
	}
	targets := map[string]string{}
	for _, s := range m3teardown.Allowlist() {
		targets[s.Target] = s.Source
		if filepathDir(s.Target) == AnchorsOf(MC.Archive())[3] {
			t.Fatalf("an r4 entry is archived in the data anchor: %s", s.Target)
		}
	}
	if len(targets) != 17 || len(MC.Archived) != 17 {
		t.Fatalf("%d targets, %d bound", len(targets), len(MC.Archived))
	}
	for target := range MC.Archived {
		if _, ok := targets[target]; !ok {
			t.Fatalf("bound target %s is not in r4's allowlist", target)
		}
	}
	// The 17 rows as the receipt lists them: sha256 of "<target> <inventory_sha256>\n"
	// sorted by target, computed by script from m5-lab02-mc-20261130-cold-r4/receipt.json.
	var rows []string
	for tg, sha := range MC.Archived {
		rows = append(rows, tg+" "+sha+"\n")
	}
	sort.Strings(rows)
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(rows, "")))); got != "bb664abf4d5ea869bc95cac505baa05012c8f176a3ba04144db949998101f889" {
		t.Fatalf("archived rows digest %s", got)
	}
	// M-B's three stages did not exist for the W2″ install.
	for _, n := range []string{"handoff-stage", "delivery-stage", "g4-fault"} {
		if _, ok := MC.Archived[AnchorsOf(MC.Archive())[1]+"/"+n]; ok {
			t.Fatalf("M-C binds %s", n)
		}
	}
	if !reflect.DeepEqual(m3teardown.Anchors, AnchorsOf(MC.Archive())) {
		t.Fatal("anchors")
	}
	x := MC.Exact
	if x == nil || x.VerifiedInPlace == nil || len(x.VerifiedInPlace) != 0 || len(x.SpecialFiles) != 0 || x.KeptSecretLike == nil || len(x.KeptSecretLike) != 0 {
		t.Fatalf("exact %+v", x)
	}
	// The removals: every required secret archived outside the lab
	// filesystem, at the M-C anchors; none in the data anchor.
	etc, varlib := AnchorsOf(MC.Archive())[0], AnchorsOf(MC.Archive())[2]
	wantRemovals := map[string]string{
		etc + "/services-configuration/ticket":                          "enrollment-ticket",
		etc + "/input-configuration/ticket":                             "enrollment-ticket",
		etc + "/control-plane-configuration/private/bootstrap.token":    "bootstrap-token",
		etc + "/control-plane-configuration/private/database-url":       "database-url",
		etc + "/control-plane-configuration/private/execution.key":      "execution-signing-key",
		etc + "/control-plane-configuration/private/node-ca/ca-key.pem": "node-issuer-key",
		etc + "/control-plane-configuration/private/server-key.pem":     "server-tls-key",
		varlib + "/server-ca/ca-key.pem":                                "server-ca-key",
	}
	if !reflect.DeepEqual(x.Removals, wantRemovals) {
		t.Fatalf("removals %v", x.Removals)
	}
	for _, s := range Secrets() {
		if !s.Required || s.Source == LabSource {
			continue
		}
		hit := false
		for p, c := range x.Removals {
			hit = hit || (c == s.Class && p == targets2(targets, s.Source)+"/"+s.Rel)
		}
		if !hit {
			t.Fatalf("required %s/%s not bound", s.Class, s.Rel)
		}
	}
	// M-C binds its own archive, stage and teardown state.
	for _, o := range []*Teardown{MA, MB} {
		if MC.Archive() == o.Archive() || MC.StateDir() == o.StateDir() || MC.TeardownState() == o.TeardownState() {
			t.Fatalf("M-C binds %s's archive", o.Name)
		}
	}
}

// TestMDBindingIsTheReport pins every M-D value against the report and
// r4's installation. The three digests were computed by script from the
// M-D resume evidence (m5-lab02-md-resume-20261201/receipt.json, the
// receipt line + newline, 3170736d…): the archived rows (sha256 of
// "<target> <inventory_sha256>\n" sorted by target), verified_not_copied
// ("<path> <sha256>\n" sorted) and special_files_not_copied (its compact
// JSON, in the receipt's order).
func TestMDBindingIsTheReport(t *testing.T) {
	defer m3teardown.Use(m3teardown.Current)
	if err := MD.bind(); err != nil {
		t.Fatal(err)
	}
	if MD.Install != m3teardown.InstallM5W5pppAbandon || MD.Archive() != "m5-20261130" || MD.Abandon != "w5ppp-i5" || MD.Report != "docs/reports/m5-lab02-md-2026-12-01.md" ||
		MD.Loss != nil || acceptLoss(MD.Install) {
		t.Fatal("M-D is not r4's w5ppp-i5 abandon installation")
	}
	for got, want := range map[string]string{
		MD.ManifestSHA256:      "b82495821af3a8c45ede5445c7121a2cd87119f1dbe8b1580ab386bd0bf7c8cc",
		MD.ReceiptSHA256:       "3170736df207a148869e1cd6dd817c55beda264b8bb0e6976b3114846c13954f",
		MD.JournalSHA256:       "73d30ef68df2093ffa83f3f8ddafa39f0b8e32d5c8dc0f620ad537746e6ad49e",
		MD.DumpSHA256:          "a4746acc8854331f8854f4ec55b4a7d7ea3468ca635e012d793dc0f05bd10583",
		MD.LabArchive.SHA256:   "a79f3f95076f8f24774510c2f60feadc56dfff0be370e70acb8cd737bff68ca5",
		MD.TeardownState():     "/opt/agents-cloud-lab/m5-teardown-20261130/state",
		MD.StateDir():          "/opt/agents-cloud-lab/m5-purge-m5-20261130/state",
		m3teardown.RuntimeRoot: "/var/lib/agents-cloud/m5-desktop-runtime",
	} {
		if got != want {
			t.Fatalf("binding %q, want %q", got, want)
		}
	}
	if MD.LabArchive.Files != 144 || MD.LabArchive.Dirs != 47 || MD.LabArchive.Bytes != 109688122 {
		t.Fatalf("lab archive %+v", MD.LabArchive)
	}
	if !reflect.DeepEqual(AnchorsOf(MD.Archive()), []string{"/etc/.agents-cloud-recovery-m5-20261130", "/opt/.agents-cloud-recovery-m5-20261130",
		"/var/lib/.agents-cloud-recovery-m5-20261130", "/var/lib/agents-cloud/.recovery-m5-20261130"}) || !reflect.DeepEqual(m3teardown.Anchors, AnchorsOf(MD.Archive())) {
		t.Fatal("anchors")
	}
	targets := map[string]string{}
	for _, s := range m3teardown.Allowlist() {
		targets[s.Target] = s.Source
		if filepathDir(s.Target) == AnchorsOf(MD.Archive())[3] {
			t.Fatalf("an r4 entry is archived in the data anchor: %s", s.Target)
		}
	}
	if len(targets) != 20 || len(MD.Archived) != 20 {
		t.Fatalf("%d targets, %d bound", len(targets), len(MD.Archived))
	}
	for target := range MD.Archived {
		if _, ok := targets[target]; !ok {
			t.Fatalf("bound target %s is not in r4's allowlist", target)
		}
	}
	digestRows := func(m map[string]string) string {
		var rows []string
		for k, v := range m {
			rows = append(rows, k+" "+v+"\n")
		}
		sort.Strings(rows)
		return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(rows, ""))))
	}
	if got := digestRows(MD.Archived); got != "f9729a9f9740eb43b0695f9aca63f509f14e92c1736fe960d7a30f3812cbb293" {
		t.Fatalf("archived rows digest %s", got)
	}
	// The three lab stages of the W2‴ install (W3‴ to W5‴).
	opt := AnchorsOf(MD.Archive())[1]
	for n, src := range map[string]string{"handoff-stage": "/opt/agents-cloud-lab/m5-handoff-407fc408-20261130",
		"delivery-stage": "/opt/agents-cloud-lab/m5-delivery-ec0c3532-20261130", "g4-fault": "/opt/agents-cloud-lab/m5-g4-fault"} {
		if _, ok := MD.Archived[opt+"/"+n]; !ok || targets[opt+"/"+n] != src {
			t.Fatalf("M-D %s: %q", n, targets[opt+"/"+n])
		}
	}
	a := MD.Install.M5.Abandon
	if a.Quarantine != "abandoned-w5ppp-i5" || a.Owner != "4e17ad4dd623897b8245f42335ccc7c9" || a.Checkpoint != "85953374cbc838f3298516bfaba61ff1" ||
		a.Launch == nil || a.Launch.Op != "8f6031a36244d5309715b25455eb6fdf" || MD.Install.M5.CandidateName != "candidate-aXSTmFd4" {
		t.Fatalf("abandon %+v", a)
	}
	x := MD.Exact
	if x == nil {
		t.Fatal("M-D has no exact binding")
	}
	// verified_not_copied: the store's and the capture's three artifacts,
	// the source jail's two disks, the target jail's two disks and its
	// checkpoint-memory.bin (the launch's payload copies), the candidate's
	// two; each at the checkpoint manifest's or the candidate's digest.
	o := a.Quarantine + "/fleet/" + a.Owner
	src := o + "/persistent-disks/" + a.Owner + "/jails/firecracker/" + a.Owner + "/root"
	dst := o + "/persistent-disks/" + a.Launch.Op + "/jails/firecracker/" + a.Launch.Op + "/root"
	want := map[string]string{
		src + "/root.ext4": a.Artifacts["root.ext4"].SHA256, src + "/data.ext4": a.Artifacts["data.ext4"].SHA256,
		dst + "/root.ext4": a.Artifacts["root.ext4"].SHA256, dst + "/data.ext4": a.Artifacts["data.ext4"].SHA256,
		dst + "/checkpoint-memory.bin":              a.Artifacts["memory.bin"].SHA256,
		"linux-images/candidate-aXSTmFd4/root.ext4": "5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521",
		"linux-images/candidate-aXSTmFd4/data.ext4": "93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17",
	}
	for _, dir := range []string{"checkpoint-artifacts", "checkpoint-captures"} {
		for name, art := range a.Artifacts {
			want[o+"/"+dir+"/"+a.Checkpoint+"/"+name] = art.SHA256
		}
	}
	if !reflect.DeepEqual(x.VerifiedInPlace, want) || len(want) != 13 || digestRows(x.VerifiedInPlace) != "4913612054f945627ffd3128e401695f4e24303459820e522220e214f995ccc6" {
		t.Fatalf("verified in place %v, want %v", x.VerifiedInPlace, want)
	}
	// That dst+"/checkpoint-memory.bin" is launchMemory(MD) is checked in
	// TestOnlyTheLaunchMemoryIsVerifiedInPlace: launchMemory is Linux-only.
	// special_files_not_copied: the stopped source jail's six entries, in
	// the receipt's order and bytes.
	var specials []string
	for _, sp := range x.SpecialFiles {
		specials = append(specials, strings.TrimPrefix(sp.Path, src+"/")+" "+sp.Kind)
		if sp.UID != 200000 || sp.GID != 200000 || sp.Links != 1 || sp.Size != 0 || sp.Device != 1792 || !strings.HasPrefix(sp.Path, src+"/") {
			t.Fatalf("special file %+v", sp)
		}
	}
	if !reflect.DeepEqual(specials, []string{"api.socket unix_socket", "dev/kvm char_device", "dev/net/tun char_device", "dev/urandom char_device",
		"dev/userfaultfd char_device", "vsock.sock unix_socket"}) {
		t.Fatalf("special files %v", specials)
	}
	raw, err := json.Marshal(x.SpecialFiles)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != "c41a2ea747d32132018a7aacb0a0a7b469e4cee816100aa469f3c63a17cbf737" {
		t.Fatalf("special files digest %s", got)
	}
	// The removals: the nine required secrets at the M-D anchors (the only
	// lab file a class names is identity.json); no kept secret-like name.
	etc, varlib, data := AnchorsOf(MD.Archive())[0], AnchorsOf(MD.Archive())[2], AnchorsOf(MD.Archive())[3]+"/"+labFS
	wantRemovals := map[string]string{
		etc + "/services-configuration/ticket":                          "enrollment-ticket",
		etc + "/input-configuration/ticket":                             "enrollment-ticket",
		etc + "/control-plane-configuration/private/bootstrap.token":    "bootstrap-token",
		etc + "/control-plane-configuration/private/database-url":       "database-url",
		etc + "/control-plane-configuration/private/execution.key":      "execution-signing-key",
		etc + "/control-plane-configuration/private/node-ca/ca-key.pem": "node-issuer-key",
		etc + "/control-plane-configuration/private/server-key.pem":     "server-tls-key",
		varlib + "/server-ca/ca-key.pem":                                "server-ca-key",
		data + "/service-agent/identity.json":                           "node-identity",
	}
	if !reflect.DeepEqual(x.Removals, wantRemovals) || x.KeptSecretLike == nil || len(x.KeptSecretLike) != 0 {
		t.Fatalf("removals %v kept %v", x.Removals, x.KeptSecretLike)
	}
	for _, s := range Secrets() {
		if !s.Required {
			continue
		}
		hit := false
		for p, c := range x.Removals {
			hit = hit || (c == s.Class && strings.HasSuffix(p, "/"+s.Rel))
		}
		if !hit {
			t.Fatalf("required %s/%s not bound", s.Class, s.Rel)
		}
	}
	// The coordinator's two required lines (2026-12-01): the transition's
	// prepared ownership record in the quarantine and the release record 02n
	// wrote.
	if !reflect.DeepEqual(x.RequiredLabFiles, []string{
		a.Quarantine + "/fleet/" + a.Owner + "/persistent-ownership/" + a.Launch.Op + ".prepared.json",
		"workspace/persistent-network/" + a.Launch.Op + ".released.json",
	}) {
		t.Fatalf("required lab files %v", x.RequiredLabFiles)
	}
	for _, o := range []*Teardown{MA, MB, MC} {
		if MD.Archive() == o.Archive() || MD.StateDir() == o.StateDir() || MD.TeardownState() == o.TeardownState() {
			t.Fatalf("M-D binds %s's archive", o.Name)
		}
		if o.Exact != nil && o.Exact.RequiredLabFiles != nil {
			t.Fatalf("%s carries required lab files", o.Name)
		}
	}
}

// TestW6BindingIsTheReport: the W6 binding is the W6 resume's receipt (r4
// ba8a55d6 with the staged vmctl 512132de, applied 2026-12-06 on the W2⁗
// install, the success path): every value, the 21 targets (helper-console
// included) and the two verified images pinned by digests computed by
// script from the evidence's receipt.json, the nine removals, and the
// coordinator's decision that the archived console tail is kept.
func TestW6BindingIsTheReport(t *testing.T) {
	defer m3teardown.Use(m3teardown.Current)
	if err := W6.bind(); err != nil {
		t.Fatal(err)
	}
	if W6.Install != m3teardown.InstallM520261204 || W6.Archive() != "m5-20261204" || W6.Abandon != "" || W6.Install.M5.Abandon != nil ||
		W6.Loss != nil || acceptLoss(W6.Install) || W6.Report != "docs/reports/m5-lab02-w6-2026-12-04.md" || len(W6.Pending) != 0 {
		t.Fatal("W6 is not r4's success-path binding of the W2⁗ install")
	}
	if m3teardown.InstallM520261204 != m3teardown.CurrentM5 || !W6.Install.M5.ConsoleTail || len(W6.Install.M5.Pending) != 0 {
		t.Fatal("W6's installation is not r4's current, fully pinned REV_S5 binding with the console tail")
	}
	for got, want := range map[string]string{
		W6.ManifestSHA256:      "c21545895c9e4cee1ba0fa082d8db2b7e75dc0dac5133657c528b916e24cff68",
		W6.ReceiptSHA256:       "56f175338e2ac14410a40ba7cbf09cc5599fb817c259c27f132cc4b5aed91165",
		W6.JournalSHA256:       "249399e5cf011803359b533486a23b522fe36034525a1c6833280c31a9edbff7",
		W6.DumpSHA256:          "21228c53b35869f49ac109eed6247e8c03ae20877bcc699e5e1487f7dbdcb4cb",
		W6.LabArchive.SHA256:   "4248cb6a4c2c78cdf26c73bbf7b5160bb79a5fcb4e34ea3ccf902f100f1762fe",
		W6.TeardownState():     "/opt/agents-cloud-lab/m5-teardown-20261204/state",
		W6.StateDir():          "/opt/agents-cloud-lab/m5-purge-m5-20261204/state",
		m3teardown.RuntimeRoot: "/var/lib/agents-cloud/m5-desktop-runtime",
	} {
		if got != want {
			t.Fatalf("binding %q, want %q", got, want)
		}
	}
	if W6.LabArchive.Files != 419 || W6.LabArchive.Dirs != 35 || W6.LabArchive.Bytes != 6768068 {
		t.Fatalf("lab archive %+v", W6.LabArchive)
	}
	anchors := AnchorsOf(W6.Archive())
	if !reflect.DeepEqual(anchors, []string{"/etc/.agents-cloud-recovery-m5-20261204", "/opt/.agents-cloud-recovery-m5-20261204",
		"/var/lib/.agents-cloud-recovery-m5-20261204", "/var/lib/agents-cloud/.recovery-m5-20261204"}) || !reflect.DeepEqual(m3teardown.Anchors, anchors) {
		t.Fatal("anchors")
	}
	// The 21 targets are r4's allowlist for the installation, every one
	// present and bound; none is in the data anchor.
	targets := map[string]string{}
	for _, s := range m3teardown.Allowlist() {
		targets[s.Target] = s.Source
		if filepathDir(s.Target) == anchors[3] {
			t.Fatalf("an r4 entry is archived in the data anchor: %s", s.Target)
		}
	}
	if len(targets) != 21 || len(W6.Archived) != 21 {
		t.Fatalf("%d targets, %d bound", len(targets), len(W6.Archived))
	}
	for target := range targets {
		if _, ok := W6.Archived[target]; !ok {
			t.Fatalf("r4 target %s is not bound", target)
		}
	}
	digestRows := func(m map[string]string) string {
		var rows []string
		for k, v := range m {
			rows = append(rows, k+" "+v+"\n")
		}
		sort.Strings(rows)
		return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(rows, ""))))
	}
	if got := digestRows(W6.Archived); got != "50164df4baafeae24ea71972d78a2107866250cd0bec6890f7e02fd0b2ea1f64" {
		t.Fatalf("archived rows digest %s", got)
	}
	// The W2⁗ install's three lab stages and the N1 console tail.
	opt, varlib := anchors[1], anchors[2]
	for target, src := range map[string]string{
		opt + "/handoff-stage":     "/opt/agents-cloud-lab/m5-handoff-407fc408-20261204",
		opt + "/delivery-stage":    "/opt/agents-cloud-lab/m5-delivery-ec0c3532-20261204",
		opt + "/g4-fault":          "/opt/agents-cloud-lab/m5-g4-fault",
		varlib + "/helper-console": m3teardown.HelperConsoleRoot,
	} {
		if targets[target] != src {
			t.Fatalf("W6 %s: %q", target, targets[target])
		}
	}
	if W6.Archived[varlib+"/helper-console"] != "e988d9a45e144d22778bfbcd8304db5cf7f9a45c9801c446853ece59c7a82904" {
		t.Fatal("helper-console inventory")
	}
	x := W6.Exact
	if x == nil {
		t.Fatal("W6 has no exact binding")
	}
	// verified_not_copied: the candidate's two images only (the success
	// path copied the workspace, which held no guest image).
	cand := "linux-images/" + W6.Install.M5.CandidateName
	if W6.Install.M5.CandidateName != "candidate-aXSTmFd4" || !reflect.DeepEqual(x.VerifiedInPlace, map[string]string{
		cand + "/data.ext4": "93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17",
		cand + "/root.ext4": "5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521",
	}) || digestRows(x.VerifiedInPlace) != "bc9de99e980645d69518c66fdd042dce3e6911e2664dddd12cd7f9c3e89853a4" {
		t.Fatalf("verified in place %v", x.VerifiedInPlace)
	}
	if x.SpecialFiles != nil || x.RequiredLabFiles != nil || x.KeptSecretLike == nil || len(x.KeptSecretLike) != 0 {
		t.Fatalf("special files %v, required %v, kept %v", x.SpecialFiles, x.RequiredLabFiles, x.KeptSecretLike)
	}
	// The removals: the nine required secrets at the W6 anchors (the only
	// lab file a class names is identity.json).
	etc, data := anchors[0], anchors[3]+"/"+labFS
	want := map[string]string{
		etc + "/services-configuration/ticket":                          "enrollment-ticket",
		etc + "/input-configuration/ticket":                             "enrollment-ticket",
		etc + "/control-plane-configuration/private/bootstrap.token":    "bootstrap-token",
		etc + "/control-plane-configuration/private/database-url":       "database-url",
		etc + "/control-plane-configuration/private/execution.key":      "execution-signing-key",
		etc + "/control-plane-configuration/private/node-ca/ca-key.pem": "node-issuer-key",
		etc + "/control-plane-configuration/private/server-key.pem":     "server-tls-key",
		varlib + "/server-ca/ca-key.pem":                                "server-ca-key",
		data + "/service-agent/identity.json":                           "node-identity",
	}
	if !reflect.DeepEqual(x.Removals, want) {
		t.Fatalf("removals %v", x.Removals)
	}
	for _, s := range Secrets() {
		if !s.Required {
			continue
		}
		hit := false
		for p, c := range x.Removals {
			hit = hit || (c == s.Class && strings.HasSuffix(p, "/"+s.Rel))
		}
		if !hit {
			t.Fatalf("required %s/%s not bound", s.Class, s.Rel)
		}
	}
	// The coordinator's decision (step 15): the archived console tail is
	// kept. No class names its tree (its source is not a class source), so
	// nothing below it can be a removal, and its file names are not
	// secret-like.
	for p := range x.Removals {
		if strings.HasPrefix(p, varlib+"/helper-console/") {
			t.Fatalf("console tail removal %s", p)
		}
	}
	for _, s := range Secrets() {
		if s.Source == m3teardown.HelperConsoleRoot || strings.HasPrefix(s.Source, m3teardown.HelperConsoleRoot+"/") {
			t.Fatalf("a secret class names the console tail: %+v", s)
		}
	}
	for _, rel := range []string{"console/0123456789abcdef0123456789abcdef/fedcba9876543210fedcba9876543210.log", "console/base/fedcba9876543210fedcba9876543210.log.1"} {
		if secretLikeFile(rel) {
			t.Fatalf("console tail name %s is secret-like", rel)
		}
	}
	for _, o := range []*Teardown{MA, MB, MC, MD} {
		if W6.Archive() == o.Archive() || W6.StateDir() == o.StateDir() || W6.TeardownState() == o.TeardownState() {
			t.Fatalf("W6 binds %s's archive", o.Name)
		}
	}
}

// TestRequiredLabBindingChecks: the required lab rows are clean lab-fs
// relative paths, sorted and distinct, never a verified image or a
// removal, and never on the accept-loss route.
func TestRequiredLabBindingChecks(t *testing.T) {
	clone := func() *Teardown {
		td := *MD
		x := *MD.Exact
		x.VerifiedInPlace, x.Removals = map[string]string{}, map[string]string{}
		for k, v := range MD.Exact.VerifiedInPlace {
			x.VerifiedInPlace[k] = v
		}
		for k, v := range MD.Exact.Removals {
			x.Removals[k] = v
		}
		x.RequiredLabFiles = append([]string(nil), MD.Exact.RequiredLabFiles...)
		td.Exact = &x
		return &td
	}
	if err := clone().check(); err != nil {
		t.Fatal(err)
	}
	r0, r1 := MD.Exact.RequiredLabFiles[0], MD.Exact.RequiredLabFiles[1]
	for name, edit := range map[string]func(x *Exact){
		"unsorted":         func(x *Exact) { x.RequiredLabFiles = []string{r1, r0} },
		"duplicate":        func(x *Exact) { x.RequiredLabFiles = []string{r0, r0, r1} },
		"empty":            func(x *Exact) { x.RequiredLabFiles = []string{"", r0} },
		"root":             func(x *Exact) { x.RequiredLabFiles = []string{"."} },
		"absolute":         func(x *Exact) { x.RequiredLabFiles = []string{"/" + r0} },
		"unclean":          func(x *Exact) { x.RequiredLabFiles = []string{r0 + "/../" + "x"} },
		"parent":           func(x *Exact) { x.RequiredLabFiles = []string{"../x"} },
		"a removal":        func(x *Exact) { x.RequiredLabFiles = []string{r0, "service-agent/identity.json"} },
		"a verified image": func(x *Exact) { x.RequiredLabFiles = []string{"linux-images/candidate-aXSTmFd4/root.ext4"} },
	} {
		td := clone()
		edit(td.Exact)
		if err := td.check(); err == nil || !strings.Contains(err.Error(), "required lab file") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Never on the accept-loss route.
	td := *MC
	x := *MC.Exact
	x.RequiredLabFiles = []string{"workspace/x.json"}
	td.Exact = &x
	if err := td.check(); err == nil || !strings.Contains(err.Error(), "required lab files on the accept-loss route") {
		t.Fatalf("accept-loss with required lab files: %v", err)
	}
}

// targets2 is the archive target of an allowlisted source.
func targets2(targets map[string]string, source string) string {
	for tg, src := range targets {
		if src == source {
			return tg
		}
	}
	return ""
}

// TestLossBindingChecks: the accept-loss binding is exact at check: only
// on the accept-loss installation, never with a lab archive, verified
// images, special files or a data-anchor removal; and no other binding
// may carry it.
func TestLossBindingChecks(t *testing.T) {
	clone := func() *Teardown {
		td := *MC
		l := *MC.Loss
		l.RunSSHDRecreated = append([]string(nil), MC.Loss.RunSSHDRecreated...)
		l.RunningServicesAdded = append([]string{}, MC.Loss.RunningServicesAdded...)
		td.Loss = &l
		x := *MC.Exact
		x.VerifiedInPlace, x.Removals = map[string]string{}, map[string]string{}
		for k, v := range MC.Exact.Removals {
			x.Removals[k] = v
		}
		x.KeptSecretLike = []string{}
		td.Exact = &x
		return &td
	}
	if err := clone().check(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(td *Teardown){
		"no loss binding":        func(td *Teardown) { td.Loss = nil },
		"attach installation":    func(td *Teardown) { td.Install = m3teardown.InstallM5W3ppColdAttachAbandon },
		"lab archive bound":      func(td *Teardown) { td.LabArchive = MB.LabArchive },
		"lab archive files only": func(td *Teardown) { td.LabArchive.Files = 1 },
		"image empty":            func(td *Teardown) { td.Loss.Image = "" },
		"image another path":     func(td *Teardown) { td.Loss.Image = "/var/lib/agents-cloud/other.xfs" },
		"decision not hex":       func(td *Teardown) { td.Loss.DecisionSHA256 = "689a63cc" },
		"boot not a uuid":        func(td *Teardown) { td.Loss.BootID = "c1613882" },
		"helper close empty":     func(td *Teardown) { td.Loss.HelperClose = "" },
		"run sshd record unset":  func(td *Teardown) { td.Loss.RunSSHDRecreated = nil },
		"services record unset":  func(td *Teardown) { td.Loss.RunningServicesAdded = nil },
		"no exact rows":          func(td *Teardown) { td.Exact = nil },
		"verified map unset":     func(td *Teardown) { td.Exact.VerifiedInPlace = nil },
		"verified image bound":   func(td *Teardown) { td.Exact.VerifiedInPlace["linux-images/c/root.ext4"] = strings.Repeat("a", 64) },
		"special file bound":     func(td *Teardown) { td.Exact.SpecialFiles = MB.Exact.SpecialFiles[:1] },
		"lab removal bound": func(td *Teardown) {
			td.Exact.Removals[AnchorsOf(MC.Archive())[3]+"/"+labFS+"/service-agent/identity.json"] = "node-identity"
		},
		"data anchor removal bound": func(td *Teardown) { td.Exact.Removals[AnchorsOf(MC.Archive())[3]+"/x"] = "server-ca-key" },
		"no removals":               func(td *Teardown) { td.Exact.Removals = map[string]string{} },
		"kept list unset":           func(td *Teardown) { td.Exact.KeptSecretLike = nil },
		"journal unfilled":          func(td *Teardown) { td.JournalSHA256 = "" },
		"no archive targets":        func(td *Teardown) { td.Archived = nil },
	} {
		td := clone()
		edit(td)
		if err := td.check(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// A binding that copied its lab filesystem never carries Loss.
	for _, o := range []*Teardown{MA, MB} {
		td := *o
		td.Loss = MC.Loss
		if err := td.check(); err == nil || !strings.Contains(err.Error(), "accept-loss binding") {
			t.Fatalf("%s with a loss binding: %v", o.Name, err)
		}
	}
}

// TestExactBindingChecks: a malformed exact binding refuses at check.
func TestExactBindingChecks(t *testing.T) {
	clone := func() *Teardown {
		td := *MB
		x := *MB.Exact
		x.VerifiedInPlace, x.Removals = map[string]string{}, map[string]string{}
		for k, v := range MB.Exact.VerifiedInPlace {
			x.VerifiedInPlace[k] = v
		}
		for k, v := range MB.Exact.Removals {
			x.Removals[k] = v
		}
		x.SpecialFiles = append([]m3teardown.SpecialFile(nil), MB.Exact.SpecialFiles...)
		x.KeptSecretLike = append([]string{}, MB.Exact.KeptSecretLike...)
		td.Exact = &x
		return &td
	}
	if err := clone().check(); err != nil {
		t.Fatal(err)
	}
	identity := AnchorsOf(MB.Archive())[3] + "/" + labFS + "/service-agent/identity.json"
	for name, edit := range map[string]func(x *Exact){
		"no verified in place":        func(x *Exact) { x.VerifiedInPlace = nil },
		"no removals":                 func(x *Exact) { x.Removals = nil },
		"kept list unset":             func(x *Exact) { x.KeptSecretLike = nil },
		"no special files in abandon": func(x *Exact) { x.SpecialFiles = nil },
		"verified digest not hex":     func(x *Exact) { x.VerifiedInPlace["linux-images/candidate-aXSTmFd4/root.ext4"] = "x" },
		"verified path absolute":      func(x *Exact) { x.VerifiedInPlace["/abs/root.ext4"] = strings.Repeat("a", 64) },
		"verified path empty":         func(x *Exact) { x.VerifiedInPlace[""] = strings.Repeat("a", 64) },
		"removal of an unknown class": func(x *Exact) { x.Removals[identity] = "node-key" },
		"removal outside the anchors": func(x *Exact) {
			x.Removals["/etc/.agents-cloud-recovery-m5-20261120/server-ca/ca-key.pem"] = "server-ca-key"
		},
		"removal at an anchor-like path": func(x *Exact) { x.Removals[AnchorsOf(MB.Archive())[0]+"x/ticket"] = "enrollment-ticket" },
		"kept list unsorted":             func(x *Exact) { x.KeptSecretLike = []string{"/b", "/a"} },
	} {
		td := clone()
		edit(td.Exact)
		if err := td.check(); err == nil || !strings.Contains(err.Error(), "exact") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The success path has no special files; one bound there refuses.
	td := clone()
	td.Abandon, td.Install = "", m3teardown.InstallM520261120
	if err := td.check(); err == nil || !strings.Contains(err.Error(), "exact special files") {
		t.Fatalf("success path with special files: %v", err)
	}
}

func TestTeardownsAndLookup(t *testing.T) {
	if t1, err := Lookup("m-a"); err != nil || t1 != MA {
		t.Fatal("m-a")
	}
	if t3, err := Lookup("m-b"); err != nil || t3 != MB {
		t.Fatal("m-b")
	}
	if t4, err := Lookup("m-c"); err != nil || t4 != MC {
		t.Fatal("m-c")
	}
	if t5, err := Lookup("m-d"); err != nil || t5 != MD {
		t.Fatal("m-d")
	}
	if t2, err := Lookup("w6"); err != nil || t2 != W6 {
		t.Fatal("w6")
	}
	if names := teardownNames(); !reflect.DeepEqual(names, []string{"m-a", "m-b", "m-c", "m-d", "w6"}) {
		t.Fatalf("teardowns %v", names)
	}
	if _, err := Lookup("m3"); err == nil {
		t.Fatal("unknown teardown accepted")
	}
	if err := W6.check(); err != nil {
		t.Fatalf("W6: %v", err)
	}
	if err := (&Teardown{Name: "p", Report: "r", Pending: []string{"x"}}).check(); err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("pending binding: %v", err)
	}
	if err := MA.check(); err != nil {
		t.Fatal(err)
	}
	if err := MB.check(); err != nil {
		t.Fatal(err)
	}
	if err := MC.check(); err != nil {
		t.Fatal(err)
	}
	if err := MD.check(); err != nil {
		t.Fatal(err)
	}
	// Only M-C binds the accept-loss shape.
	for _, td := range Teardowns {
		if (td.Loss != nil) != (td == MC) {
			t.Fatalf("teardown %s accept-loss binding", td.Name)
		}
	}
	// Every filled binding after M-A carries its exact rows (M-A's part L ran
	// before they existed); W6 added them with its values.
	for _, td := range Teardowns {
		if len(td.Pending) == 0 && td != MA && td.Exact == nil {
			t.Fatalf("teardown %s has no exact binding", td.Name)
		}
	}
	if MA.Exact != nil {
		t.Fatal("M-A's binding changed after its purge ran")
	}
	// The abandon name must be the installation's abandon shape, both ways.
	for _, name := range []string{"", "other"} {
		td := *MA
		td.Abandon = name
		if err := td.check(); err == nil || !strings.Contains(err.Error(), "abandon binding") {
			t.Fatalf("abandon %q: %v", name, err)
		}
	}
	td := Teardown{Name: "empty", Report: "r", Install: MA.Install, Abandon: "w3c-f4"}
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
	// A filled W6 must bind another archive than M-A's, M-B's, M-C's and M-D's (anchors and stage).
	if W6.Install != nil && (W6.Archive() == MA.Archive() || W6.Archive() == MB.Archive() || W6.Archive() == MC.Archive() || W6.Archive() == MD.Archive()) {
		t.Fatal("W6 binds M-A's, M-B's, M-C's or M-D's archive")
	}
	if W6.Install != m3teardown.InstallM520261204 || W6.Report != "docs/reports/m5-lab02-w6-2026-12-04.md" || len(W6.Pending) != 0 {
		t.Fatalf("W6 is not the REV_S5 reinstall's binding: %q %v", W6.Report, W6.Pending)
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
	defer m3teardown.Use(m3teardown.Current)
	PrintAllowlist(&b, W6)
	out := b.String()
	for _, absent := range []string{"pending values", "binding:", "helper-console", "required: ", "accept-loss", "abandon w"} {
		if strings.Contains(out, absent) {
			t.Fatalf("W6 allowlist holds %q", absent)
		}
	}
	for _, present := range []string{"input: r4 teardown (success path)", "remove: node-identity: ", "installation: m5-20261204"} {
		if !strings.Contains(out, present) {
			t.Fatalf("W6 allowlist omits %q", present)
		}
	}
	if n := strings.Count(out, "exact removal: "); n != 9 {
		t.Fatalf("W6 allowlist: %d exact removals", n)
	}
}
