package machines

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The Linux disclosure states what the code does today: disks are copied
// unscrubbed (SNP-34) and only the guestbootstrap.ResetIdentity set is reset.
func TestLinuxForkDisclosureStatesCopiedCredentialsAndPlatformReset(t *testing.T) {
	d := LinuxForkDisclosure()
	if d.Version != 1 {
		t.Fatal("version", d.Version)
	}
	copied := "," + strings.Join(d.Copied, ",") + ","
	for _, item := range []string{"root_and_data_disks", "application_data", "app_credentials_and_tokens", "private_keys_and_user_ssh_keys", "application_generated_identifiers", "container_and_docker_identity"} {
		if !strings.Contains(copied, ","+item+",") {
			t.Fatal("copied misses", item, d.Copied)
		}
	}
	// guestbootstrap.ResetIdentity resets the same platform identity for
	// Android and Linux guests.
	if !reflect.DeepEqual(d.Reset, androidruntime.AndroidForkDisclosure().Reset) || strings.Join(d.Reset, ",") != "os_machine_id,hostname,dbus_machine_id,systemd_random_seed,ssh_host_keys" {
		t.Fatal("reset", d.Reset)
	}
	for _, phrase := range []string{"Forking this Linux machine", "byte for byte", "stopped", "credentials and tokens", "private keys", "Nothing on the disks is scrubbed", "Before any tenant code runs", "only the platform identity", "machine-id, hostname, D-Bus machine-id, systemd random seed and SSH host keys", "same project", "memory and running processes are not copied", "rotate or revoke"} {
		if !strings.Contains(d.Summary, phrase) {
			t.Fatal("summary misses", phrase)
		}
	}
	raw, _ := json.Marshal(d)
	if strings.Contains(strings.ToLower(string(raw)), "android") {
		t.Fatal("Linux disclosure mentions Android", string(raw))
	}
	// A fresh copy each call: callers cannot alter the fixed text.
	d.Copied[0], d.Reset[0] = "x", "x"
	if again := LinuxForkDisclosure(); again.Copied[0] != "root_and_data_disks" || again.Reset[0] != "os_machine_id" {
		t.Fatal("shared disclosure slices")
	}
}

func TestTemplateForkDisclosureSelectsByRuntimeShape(t *testing.T) {
	shape := hostruntime.AndroidRuntimeShape()
	if d := templateForkDisclosure(TemplateSpec{RuntimeProfile: &shape}); !reflect.DeepEqual(d, androidruntime.AndroidForkDisclosure()) {
		t.Fatal("Android template", d.Summary)
	}
	other := shape
	other.VCPUs++
	for _, spec := range []TemplateSpec{{}, {RuntimeProfile: &other}} {
		if d := templateForkDisclosure(spec); !reflect.DeepEqual(d, LinuxForkDisclosure()) {
			t.Fatal("Linux template", spec, d.Summary)
		}
	}
}

// The discovery field is optional: a template without it encodes exactly as
// before, and older answers without it still decode.
func TestTemplateForkDisclosureFieldIsAdditive(t *testing.T) {
	raw, _ := json.Marshal(Template{ID: "linux"})
	if strings.Contains(string(raw), "fork_disclosure") {
		t.Fatal("empty disclosure encoded", string(raw))
	}
	d := LinuxForkDisclosure()
	raw, _ = json.Marshal(Template{ID: "linux", ForkDisclosure: &d})
	var back Template
	if json.Unmarshal(raw, &back) != nil || back.ForkDisclosure == nil || !reflect.DeepEqual(*back.ForkDisclosure, d) || back.Android != nil {
		t.Fatal("round trip", string(raw))
	}
	var old Template
	if json.Unmarshal([]byte(`{"id":"old","spec":{}}`), &old) != nil || old.ForkDisclosure != nil {
		t.Fatal("older answer")
	}
}

// docs/fork-semantics.md names every copied and reset entry of the Linux
// disclosure, and nothing else, so the tenant page and the API cannot drift.
func TestForkSemanticsPageListsLinuxDisclosureEntries(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "fork-semantics.md"))
	if err != nil {
		t.Fatal(err)
	}
	entries := func(heading string) []string {
		t.Helper()
		text := string(raw)
		start := strings.Index(text, "\n"+heading+"\n")
		if start < 0 {
			t.Fatal("missing section", heading)
		}
		text = text[start+len(heading)+2:]
		if end := strings.Index(text, "\n## "); end >= 0 {
			text = text[:end]
		}
		seen := map[string]bool{}
		var out []string
		for _, line := range strings.Split(text, "\n") {
			if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "|---") {
				continue
			}
			cells := strings.Split(strings.Trim(line, "| "), " | ")
			last := cells[len(cells)-1]
			if strings.HasPrefix(last, "`copied`") || strings.HasPrefix(last, "`reset`") {
				continue // header row
			}
			if !strings.HasPrefix(last, "`") || !strings.HasSuffix(last, "`") {
				t.Fatalf("%s row without an API entry: %q", heading, line)
			}
			if v := strings.Trim(last, "`"); !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
		sort.Strings(out)
		return out
	}
	sorted := func(v []string) []string {
		out := append([]string(nil), v...)
		sort.Strings(out)
		return out
	}
	d := LinuxForkDisclosure()
	if got := entries("## What a fork copies"); !reflect.DeepEqual(got, sorted(d.Copied)) {
		t.Fatal("copied entries on the page", got, "code", d.Copied)
	}
	if got := entries("## What a fork resets"); !reflect.DeepEqual(got, sorted(d.Reset)) {
		t.Fatal("reset entries on the page", got, "code", d.Reset)
	}
}
