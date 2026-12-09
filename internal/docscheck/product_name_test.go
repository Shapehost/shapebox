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
// R4). The old product name in its prose form (two words with a space, any
// case) is refused in every repository text file outside the historical
// records, except the phrases listed in productNameAllowed. Each allowed entry
// is the text that follows the old name up to the end of its phrase, so the
// list names no old-name text itself. The hyphenated and underscored forms are
// identifiers (headers, cookies, units, paths, metrics, env vars): their own
// slices rename them. README.md, SECURITY.md and NOTICE carry no form of the
// old name at all except the GitHub repository URL (moved by R11), and NOTICE
// no longer names bothy.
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
	// Node unit descriptions: the M5 delivery unit goldens
	// (internal/serviceinstall/m5_delivery_units_test.go) are the installer's
	// bytes; they change with the unit names in R8.
	"internal/serviceinstall/units.go":      {"unprivileged inventory agent": true, "privileged local helper": true},
	"internal/serviceinstall/forwarding.go": {"owned IPv4 forwarding preparation": true},
	"internal/installer/service.go":         {"inventory node agent": true},
	// The node CA subject is persisted in the CA certificate: a wire
	// identifier renamed by R6 (§4.3.4).
	"internal/nodepki/pki.go": {"node CA": true},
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
}

var (
	productNameRE = regexp.MustCompile("(?i)\\bagents[ ]cloud\\b([^\"`\\n\\\\<|]*)")
	// productHeadlineRE is every form of the old name, for the three
	// top-level files.
	productHeadlineRE = regexp.MustCompile(`(?i)agents[-_ ]?cloud`)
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
		for i, line := range strings.Split(text, "\n") {
			for _, m := range productNameRE.FindAllStringSubmatch(line, -1) {
				phrase := strings.TrimSpace(m[1])
				if productNameAllowed[file][phrase] {
					seen[file+"\x00"+phrase] = true
					continue
				}
				out = append(out, file+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(m[0])+": the product name is Shapebox (only the R6/R8-owned and lab phrases in productNameAllowed keep the old name)")
			}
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
		"ui title":          {base(map[string]string{"internal/httpapi/assets.go": "<title>" + old + "</title>\n"}), "the product name is Shapebox"},
		"lower case":        {base(map[string]string{"docs/operator/x.md": "the " + strings.ToLower(old) + " node\n"}), "the product name is Shapebox"},
		"allowed elsewhere": {base(map[string]string{"packaging/systemd/x.service": "Description=" + old + " control plane\n"}), "the product name is Shapebox"},
		"new phrase":        {base(map[string]string{"internal/nodepki/pki.go": `CommonName: "` + old + ` root CA"` + "\n"}), "the product name is Shapebox"},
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
