package m3purge

import (
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/m3teardown"
)

// TestSecretsTable pins the reviewed allowlist, written out.
func TestSecretsTable(t *testing.T) {
	type row struct{ class, source, name, owner string }
	var got []row
	for _, s := range Secrets() {
		n := s.Rel
		if n == "" {
			n = "re:" + s.Pattern
		}
		got = append(got, row{s.Class, s.Source, n, string(s.Owner)})
	}
	want := []row{
		{"database-url", "/etc/agents-cloud", "private/database-url", "control_plane_account"},
		{"server-tls-key", "/etc/agents-cloud", "private/server-key.pem", "control_plane_account"},
		{"node-issuer-key", "/etc/agents-cloud", "private/node-ca/ca-key.pem", "control_plane_account"},
		{"execution-signing-key", "/etc/agents-cloud", "private/execution.key", "control_plane_account"},
		{"bootstrap-token", "/etc/agents-cloud", "private/bootstrap.token", "control_plane_account"},
		{"server-ca-key", "/var/lib/agents-cloud-m3-ca", "ca-key.pem", "root"},
		{"enrollment-ticket", "/etc/agents-cloud-input", "ticket", "root"},
		{"enrollment-ticket", "/etc/agents-cloud-services", "ticket", "root"},
		{"publication-credentials", "/etc/agents-cloud-services", "publication-credentials.json", "root"},
		{"node-identity", "/var/lib/agents-cloud/service-agent", "identity.json", "node_account"},
		{"node-identity", "/var/lib/agents-cloud/service-agent", `re:\.identity-[0-9]+`, "node_account"},
		{"node-certificate-recovery", "/var/lib/agents-cloud/service-agent", "certificate-recovery.json", "node_account"},
		{"node-certificate-recovery", "/var/lib/agents-cloud/service-agent", `re:certificate-recovery-[0-9a-f]{64}\.json`, "node_account"},
		{"node-certificate-recovery", "/var/lib/agents-cloud/service-agent", `re:\.certificate-recovery-[0-9]+`, "node_account"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("secrets table\n got %v\nwant %v", got, want)
	}
	for _, s := range Secrets() {
		if s.Required != (s.Class != "publication-credentials" && s.Rel != "" && s.Rel != "certificate-recovery.json") {
			t.Fatalf("required flag of %s/%s", s.Source, s.Rel)
		}
	}
}

func TestSecretMatchIsWholeName(t *testing.T) {
	var id, rec, tmp Secret
	for _, s := range Secrets() {
		if s.Pattern != "" && s.Class == "node-identity" {
			id = s
		}
		if s.Pattern != "" && s.Class == "node-certificate-recovery" && rec.Pattern == "" {
			rec = s
		} else if s.Pattern != "" && s.Class == "node-certificate-recovery" {
			tmp = s
		}
	}
	for rel, want := range map[string]bool{".certificate-recovery-123": true, ".certificate-recovery-": false, ".certificate-recovery-1.json": false,
		"certificate-recovery-123": false, "a/.certificate-recovery-1": false} {
		if tmp.match(rel) != want {
			t.Fatalf("%q: %v", rel, !want)
		}
	}
	for rel, want := range map[string]bool{".identity-1": true, ".identity-": false, "x.identity-1": false, ".identity-1x": false, "a/.identity-1": false} {
		if id.match(rel) != want {
			t.Fatalf("%q: %v", rel, !want)
		}
	}
	h := strings.Repeat("0", 64)
	for rel, want := range map[string]bool{"certificate-recovery-" + h + ".json": true, "certificate-recovery-" + h + ".jsonx": false,
		"certificate-recovery-" + h[:63] + ".json": false, "d/certificate-recovery-" + h + ".json": false} {
		if rec.match(rel) != want {
			t.Fatalf("%q: %v", rel, !want)
		}
	}
}

// TestBindingIsTheTeardownsInstallation: the anchors, state and targets the
// purge binds are m3teardown's for 19 November, and the report's prefixes
// cover exactly its 21 archive targets.
func TestBindingIsTheTeardownsInstallation(t *testing.T) {
	defer m3teardown.Use(m3teardown.Current)
	m3teardown.Use(m3teardown.Install20261118)
	if !reflect.DeepEqual(m3teardown.Anchors, AnchorsOf(Retained)) {
		t.Fatal("retained anchors differ from the 18 November teardown's")
	}
	if err := bind(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m3teardown.Anchors, AnchorsOf(Installation)) || m3teardown.StateDir != TeardownState {
		t.Fatal("bound anchors or state differ")
	}
	targets := map[string]bool{}
	for _, s := range m3teardown.Allowlist() {
		targets[s.Target] = true
	}
	if len(targets) != 21 || len(Bound.InventoryPrefixes) != 21 {
		t.Fatalf("%d targets, %d prefixes", len(targets), len(Bound.InventoryPrefixes))
	}
	for target, p := range Bound.InventoryPrefixes {
		if !targets[target] || len(p) != 8 {
			t.Fatalf("prefix for %s", target)
		}
	}
	if !reflect.DeepEqual(Bound.Anchors, AnchorsOf(Installation)) {
		t.Fatal("bound anchors")
	}
	// Every secret's source is an allowlisted tree.
	sources := map[string]bool{}
	for _, s := range m3teardown.Allowlist() {
		sources[s.Source] = true
	}
	for _, s := range Secrets() {
		if !sources[s.Source] {
			t.Fatalf("secret source %s is not archived", s.Source)
		}
	}
	for _, a := range AnchorsOf(Retained) {
		for _, b := range AnchorsOf(Installation) {
			if under(a, b) || under(b, a) {
				t.Fatal("anchors overlap")
			}
		}
	}
}
