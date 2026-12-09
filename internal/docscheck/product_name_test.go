package docscheck

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The product is Shapebox (docs/design/rename-shapebox.md §4.3.1, rename slice
// R4). The old product name in its prose form (two words in any case, apart
// by spaces or tabs or wrapped onto the next line, a comment marker allowed
// there) is refused in every repository text file outside the historical
// records, except the phrases listed in productNameAllowed. Each allowed entry
// is the text that follows the old name up to the end of its phrase, so the
// list names no old-name text itself; each must occur exactly once in its
// file, so neither a lost nor an added occurrence passes. The hyphenated,
// underscored and run-together forms are identifiers (headers, cookies, units,
// paths, metrics, alert names, env vars): their own slices rename them.
// README.md, SECURITY.md and NOTICE carry no form of the old name at all
// except the GitHub repository URL (moved by R11), and NOTICE no longer names
// bothy.
var productNameAllowed = map[string]map[string]bool{
	// Unit Description= and sysusers GECOS text moved from R4 to R8 (rename
	// slice R4, coordinator decision of 2026-12-09): the LW1 release-N install
	// pins (scripts/lab/test_release_n_install_pins.py) hold the shipped
	// control-plane unit and sysusers file at their M5/G3 digests, and R8
	// renames those files anyway.
	"packaging/systemd/agents-cloud-control-plane.service":        {"control plane": true},
	"packaging/systemd/agents-cloud-control-plane-backup.service": {"scheduled control-plane backup": true},
	"packaging/systemd/agents-cloud-control-plane-backup.timer":   {"control-plane backup": true},
	"packaging/sysusers.d/agents-cloud-control-plane.conf":        {"control plane": true},
	"internal/releasebuild/packaging_test.go":                     {"control plane": true},
	// Node unit descriptions change with the node unit names in R8 (§4.4);
	// the serviceinstall ones are also the M5 delivery unit goldens
	// (internal/serviceinstall/m5_delivery_units_test.go).
	"internal/serviceinstall/units.go":      {"unprivileged inventory agent": true, "privileged local helper": true},
	"internal/serviceinstall/forwarding.go": {"owned IPv4 forwarding preparation": true},
	"internal/installer/service.go":         {"inventory node agent": true},
	// The CI runner hosts and their units are lab infrastructure named for
	// the lab (§4.6).
	"deploy/ci-runner/install-guest.sh": {"isolated CPU runner": true},
	"deploy/ci-runner/provision-lab.sh": {"CI VM": true},
	"docs/ci-lab-hetzner.md":            {"development VM. Resource bounds:": true},
	// The M3 teardown runbook records the GECOS of a real lab install.
	"docs/runbooks/m3-lab02-teardown.md": {"control plane": true},
}

// productNameSkipped are the historical records (§5), lab tooling and image
// builders (scripts/lab/: pinned M5 scripts, R9 rootfs builders, lab APK
// signing names), the Android test fixtures (§4.5) and the rename plan itself.
var productNameSkipped = []string{
	"docs/reports/", "docs/runbooks/m5-", "docs/design/rename-shapebox.md",
	"scripts/lab/", "fixtures/",
	"internal/m5purge/", "internal/m3purge/", "internal/m3teardown/", "internal/d03teardown/",
	"cmd/lab-m5-", "cmd/lab-m3-", "cmd/lab-d03-teardown/",
	// The other rename guards name the old forms in their patterns and
	// planted cases.
	"internal/docscheck/cli_name_test.go", "internal/docscheck/metric_names_test.go",
	"internal/docscheck/release_name_test.go", "internal/docscheck/wire_identifiers_test.go",
}

var (
	productNameRE = regexp.MustCompile("(?i)\\bagents(?:[ \\t]+|[ \\t]*\\r?\\n[ \\t]*(?:(?://|#|\\*|--|;|>)[ \\t]*)?)cloud\\b([^\"`\\r\\n\\\\<|]*)")
	// productHeadlineRE is every form of the old name, for the three
	// top-level files.
	productHeadlineRE = regexp.MustCompile(`(?i)agents[-_\s]*cloud`)
	bothyRE           = regexp.MustCompile(`(?i)\bbothy\b`)
)

const productRepoURL = "github.com/ccycv/agents-cloud"

var productHeadlineFiles = []string{"README.md", "SECURITY.md", "NOTICE"}

const productNotice = "Shapebox\nCopyright 2026 The Shapebox Authors\n"

func productNameSkip(file string) bool {
	for _, p := range productNameSkipped {
		if strings.HasPrefix(file, p) {
			return true
		}
	}
	return false
}

// checkProductName checks files (repository-relative path to content).
func checkProductName(files map[string]string) []string {
	var out []string
	seen := map[string]bool{}
	for file, text := range files {
		if productNameSkip(file) {
			continue
		}
		for _, m := range productNameRE.FindAllStringSubmatchIndex(text, -1) {
			phrase := strings.TrimSpace(text[m[2]:m[3]])
			if key := file + "\x00" + phrase; productNameAllowed[file][phrase] && !seen[key] {
				seen[key] = true
				continue
			}
			line := strconv.Itoa(strings.Count(text[:m[0]], "\n") + 1)
			out = append(out, file+":"+line+": "+strings.Join(strings.Fields(text[m[0]:m[1]]), " ")+": the product name is Shapebox (only the R6/R8-owned and lab phrases in productNameAllowed keep the old name, once each)")
		}
	}
	for _, file := range productHeadlineFiles {
		text, ok := files[file]
		if !ok {
			out = append(out, file+": missing")
			continue
		}
		if productHeadlineRE.MatchString(strings.ReplaceAll(text, productRepoURL, "")) {
			out = append(out, file+": names the old product; only the repository URL "+productRepoURL+" may stay until R11")
		}
	}
	if text := files["NOTICE"]; !strings.HasPrefix(text, productNotice) || bothyRE.MatchString(text) {
		out = append(out, "NOTICE: must start "+strings.ReplaceAll(productNotice, "\n", `\n`)+" and not name bothy")
	}
	for file, phrases := range productNameAllowed {
		for p := range phrases {
			if !seen[file+"\x00"+p] {
				out = append(out, file+": allowed phrase "+`"`+p+`"`+" is gone; remove it from productNameAllowed")
			}
		}
	}
	sort.Strings(out)
	return out
}

// productNameFiles reads every text file of the repository that the guard
// checks (indexRepoFiles skips .git, node_modules and every private/ folder).
func productNameFiles(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, paths := range indexRepoFiles(t) {
		for _, rel := range paths {
			if productNameSkip(rel) {
				continue
			}
			b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.IndexByte(b[:min(len(b), 8192)], 0) >= 0 {
				continue // binary
			}
			files[rel] = string(b)
		}
	}
	return files
}

func TestProductNameIsShapebox(t *testing.T) {
	if p := checkProductName(productNameFiles(t)); len(p) != 0 {
		t.Fatalf("old product name residue:\n%s", strings.Join(p, "\n"))
	}
}

// TestProductNameGuardRefuses runs the guard over planted files.
func TestProductNameGuardRefuses(t *testing.T) {
	old := "Agents" + " Cloud"
	base := func(extra map[string]string) map[string]string {
		files := map[string]string{
			"README.md":   "# Shapebox\n",
			"SECURITY.md": "Report at `https://" + productRepoURL + "/security/advisories/new`.\n",
			"NOTICE":      productNotice + "\nThis product is licensed under the Apache License.\n",
		}
		for file, phrases := range productNameAllowed {
			for p := range phrases {
				files[file] += "Description=" + old + " " + p + "\n"
			}
		}
		for k, v := range extra {
			files[k] += v
		}
		return files
	}
	if p := checkProductName(base(map[string]string{
		"docs/reports/x-2026-12-01.md":      old + " was here\n",
		"docs/runbooks/m5-lab02-x.md":       old + " was here\n",
		"scripts/lab/build-linux-rootfs.sh": "echo " + old + " guest\n",
		"fixtures/android-x/Manifest.xml":   `label="` + old + ` X"` + "\n",
		"internal/m3teardown/spec.go":       `"` + old + ` control plane"` + "\n",
		"docs/design/rename-shapebox.md":    old + " becomes Shapebox\n",
		"internal/httpapi/x.go":             "agents-cloud-terminal-v1 X-Agents-Cloud-Request AgentsCloudX\n",
	})); len(p) != 0 {
		t.Fatalf("a skipped, allowed or identifier form was refused: %v", p)
	}
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"ui title":        {base(map[string]string{"internal/httpapi/assets.go": "<title>" + old + "</title>\n"}), "the product name is Shapebox"},
		"lower case":      {base(map[string]string{"docs/operator/x.md": "the " + strings.ToLower(old) + " node\n"}), "the product name is Shapebox"},
		"upper case":      {base(map[string]string{"docs/operator/x.md": "THE " + strings.ToUpper(old) + " NODE\n"}), "the product name is Shapebox"},
		"double space":    {base(map[string]string{"docs/operator/x.md": "the " + strings.Replace(old, " ", "  ", 1) + " node\n"}), "docs/operator/x.md:1: " + old + " node: the product"},
		"tab":             {base(map[string]string{"docs/operator/x.md": "the Agents\tCloud node\n"}), "the product name is Shapebox"},
		"wrapped prose":   {base(map[string]string{"docs/operator/x.md": "intro\nrun the Agents\nCloud control plane\n"}), "docs/operator/x.md:2: " + old + " control plane: the product"},
		"wrapped comment": {base(map[string]string{"internal/x/x.go": "// the Agents\n// Cloud node\n"}), "the product name is Shapebox"},
		"wrapped quote":   {base(map[string]string{"docs/operator/x.md": "> the agents\r\n> cloud node\r\n"}), "the product name is Shapebox"},
		"allowed twice":   {base(map[string]string{"internal/installer/service.go": "Description=" + old + " inventory node agent\n"}), "internal/installer/service.go:2: " + old + " inventory node agent: the product"},
		"exception gone": {func() map[string]string {
			f := base(nil)
			delete(f, "internal/installer/service.go")
			return f
		}(), `internal/installer/service.go: allowed phrase "inventory node agent" is gone`},
		"allowed elsewhere": {base(map[string]string{"packaging/systemd/x.service": "Description=" + old + " control plane\n"}), "the product name is Shapebox"},
		"new phrase":        {base(map[string]string{"internal/installer/service.go": "Description=" + old + " root CA\n"}), "the product name is Shapebox"},
		"readme title":      {base(map[string]string{"README.md": "# " + old + "\n"}), "the product name is Shapebox"},
		"readme slug":       {base(map[string]string{"README.md": "The agents-cloud project.\n"}), "README.md: names the old product"},
		"security slug":     {base(map[string]string{"SECURITY.md": "Report agents_cloud bugs.\n"}), "SECURITY.md: names the old product"},
		"notice bothy":      {base(map[string]string{"NOTICE": "The project will be renamed `bothy`.\n"}), "not name bothy"},
		"notice header": {func() map[string]string {
			f := base(nil)
			f["NOTICE"] = "agents-cloud\nCopyright 2026 The agents-cloud Authors\n"
			return f
		}(), "NOTICE: must start"},
		"stale allowlist": {map[string]string{"README.md": "# Shapebox\n", "SECURITY.md": "", "NOTICE": productNotice}, "is gone"},
	} {
		if p := checkProductName(c.files); len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: got %v, want a refusal containing %q", name, p, c.want)
		}
	}
}
