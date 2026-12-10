package docscheck

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The public wire identifiers are Shapebox names (docs/design/rename-shapebox.md
// §4.3.4, rename slice R6, owner decision Q3: a fresh reinstall, no dual
// names): the browser and node relay WebSocket subprotocols and the helper
// upgrade tokens (shapebox-…-vN), the session, dev, OIDC and preview cookies
// (__Host-shapebox…, shapebox-dev), the X-Shapebox-… and Shapebox-Relay-Refusals
// headers, the node certificate URI spiffe://shapebox/nodes/<id>, the node CA
// subject CN=Shapebox node CA and the Postgres setting shapebox.audit_head.
// Both ends of each name ship from this tree, so the old name is refused in
// every file, in any case: code, tests, scripts, the UI and live docs.
//
// Not checked: records of the past (dated reports, the M5 runbooks, the
// pinned M5 lab scripts and verify-bootstrap.py, the historical lab
// teardown and purge packages of §5) and the frozen hashed separators of
// §4.3.3, which no pattern below matches (agents-cloud-preview-origin-v1,
// agents-cloud/preview-<purpose>/v1). wireIdentifierAllowed lists, by file
// and pattern, the few live documents that still quote an old identifier and
// the pinned lab tools that keep the names of the builds they were pinned for.
var wireIdentifierPatterns = []struct{ name, pattern, now string }{
	{"subprotocol", `agents-cloud-(node-)?(terminal|desktop|desktop-data|file-stream|file-data|preview|preview-data)-v[0-9]`, "shapebox-…-vN"},
	{"header", `x-agents-cloud-(request|operation|vmm-exit|failure-cause)\b|agents-cloud-relay-refusals`, "X-Shapebox-… or Shapebox-Relay-Refusals"},
	{"cookie", `__host-agents-cloud`, "__Host-shapebox…"},
	{"dev cookie", `agents-cloud-dev\b`, "shapebox-dev"},
	{"node identity", `spiffe://agents-cloud`, "spiffe://shapebox/nodes/<id>"},
	{"node CA", `agents cloud node ca`, "CN=Shapebox node CA"},
	{"audit setting", `agents_cloud\.audit_head`, "shapebox.audit_head"},
}

var wireIdentifierRE = func() []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, p := range wireIdentifierPatterns {
		out = append(out, regexp.MustCompile(`(?i)`+p.pattern))
	}
	return out
}()

// wireIdentifierAllowed: live files that keep an old identifier, by pattern
// name, each with its reason.
var wireIdentifierAllowed = map[string]map[string]bool{
	// The rename plan's inventory names the old identifiers (§4.3.4).
	"docs/design/rename-shapebox.md": {"subprotocol": true, "header": true, "cookie": true, "dev cookie": true, "node identity": true, "node CA": true, "audit setting": true},
	// Rows recording fixed findings and past status quote the names of their day.
	"docs/security/findings-register.md": {"header": true},
	"docs/implementation-tracker.md":     {"header": true},
	// COMPOSE_PROJECT_NAME=agents-cloud-dev, a compose project, not the cookie
	// (the compose defaults are rename slice R8, §4.4).
	"docs/control-plane-compose.md": {"dev cookie": true},
	// The preview gateway still reserves the pre-rename cookie names; this
	// test has a guest try to set them and a browser send them.
	"internal/previewgateway/platform_cookies_test.go": {"cookie": true, "dev cookie": true},
	// Pinned lab tools speak the names of the builds they were pinned for.
	// The LW5 fault tools: SHA-256 rows of docs/runbooks/checkpoint-fault-gates.md,
	// checked by scripts/lab/test_lw5_lab02_pins.py.
	"scripts/lab/lw5_lab02/lw5-stale-grant.sh": {"header": true},
	"scripts/lab/test_lw5_lab02_payloads.py":   {"header": true},
	// The M3 browser adapter (SHA-256 row of docs/runbooks/m3-loopback-origin.md),
	// its tests and the executor's fake dashboard it runs against.
	"scripts/lab/persistent_workflow_browser.mjs":                  {"subprotocol": true, "cookie": true},
	"scripts/lab/persistent_workflow_browser_desktop_test.mjs":     {"cookie": true},
	"scripts/lab/persistent_workflow_browser_files_test.mjs":       {"subprotocol": true},
	"scripts/lab/persistent_workflow_browser_integration_test.mjs": {"subprotocol": true},
	"scripts/lab/persistent_workflow_browser_memory_test.mjs":      {"subprotocol": true, "cookie": true},
	"scripts/lab/persistent_workflow_browser_signals_test.mjs":     {"subprotocol": true},
	"scripts/lab/m3_browser_executor/memory_probe_fake.mjs":        {"subprotocol": true, "cookie": true},
}

var wireIdentifierSkipped = []string{
	"docs/reports/", "docs/runbooks/m5-",
	"scripts/lab/teardown-", "scripts/lab/purge-", "scripts/lab/test_m5_", "scripts/release/verify-bootstrap.py",
	"internal/m5purge/", "internal/m3purge/", "internal/m3teardown/", "internal/d03teardown/",
	"cmd/lab-m5-", "cmd/lab-m3-", "cmd/lab-d03-teardown/",
	// This guard and the other rename guards name the old identifiers in their
	// patterns and planted cases.
	"internal/docscheck/wire_identifiers_test.go", "internal/docscheck/product_name_test.go",
	"internal/docscheck/metric_names_test.go", "internal/docscheck/release_name_test.go",
	"internal/docscheck/cli_name_test.go", "internal/docscheck/test_env_names_test.go",
}

type wireFile struct {
	path string
	body []byte
}

func checkWireIdentifiers(files []wireFile) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range files {
		skip := false
		for _, p := range wireIdentifierSkipped {
			skip = skip || strings.HasPrefix(f.path, p)
		}
		if skip {
			continue
		}
		for i, re := range wireIdentifierRE {
			name := wireIdentifierPatterns[i].name
			locs := re.FindAllIndex(f.body, -1)
			if len(locs) == 0 {
				continue
			}
			if wireIdentifierAllowed[f.path][name] {
				seen[f.path+"\x00"+name] = true
				continue
			}
			for _, l := range locs {
				line := 1 + bytes.Count(f.body[:l[0]], []byte("\n"))
				out = append(out, f.path+":"+strconv.Itoa(line)+": "+strconv.Quote(string(f.body[l[0]:l[1]]))+" is the old "+name+"; the wire name is now "+wireIdentifierPatterns[i].now)
			}
		}
	}
	for file, names := range wireIdentifierAllowed {
		for name := range names {
			if !seen[file+"\x00"+name] {
				out = append(out, file+": allowed old "+name+" is gone; remove it from wireIdentifierAllowed")
			}
		}
	}
	sort.Strings(out)
	return out
}

// readWireFiles reads every repository file except .git, node_modules,
// private/ (evidence folders) and binary files.
func readWireFiles(t *testing.T) []wireFile {
	t.Helper()
	var files []wireFile
	err := filepath.WalkDir(repoRoot, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			switch e.Name() {
			case ".git", "node_modules", "private":
				return filepath.SkipDir
			}
			return nil
		}
		if !e.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			return err
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if bytes.IndexByte(body, 0) < 0 {
			files = append(files, wireFile{filepath.ToSlash(rel), body})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestWireIdentifiersAreShapebox(t *testing.T) {
	if p := checkWireIdentifiers(readWireFiles(t)); len(p) != 0 {
		t.Fatalf("old agents-cloud wire identifiers (rename slice R6):\n%s", strings.Join(p, "\n"))
	}
}

// TestWireIdentifierGuardRefuses runs the guard over planted files.
func TestWireIdentifierGuardRefuses(t *testing.T) {
	base := func(extra ...wireFile) []wireFile {
		files := []wireFile{{"internal/userclient/client.go", []byte(`return "__Host-shapebox"`)}}
		for file, names := range wireIdentifierAllowed {
			var body []string
			for i, p := range wireIdentifierPatterns {
				if names[p.name] {
					body = append(body, []string{"agents-cloud-terminal-v1", "X-Agents-Cloud-Request", "__Host-agents-cloud", "agents-cloud-dev", "spiffe://agents-cloud/nodes/x", "Agents Cloud node CA", "agents_cloud.audit_head"}[i])
				}
			}
			files = append(files, wireFile{file, []byte(strings.Join(body, "\n"))})
		}
		return append(files, extra...)
	}
	if p := checkWireIdentifiers(base(
		wireFile{"docs/reports/m3-2026-11-20.md", []byte("`agents-cloud-terminal-v1` and `__Host-agents-cloud`")},
		wireFile{"internal/m5purge/plan.go", []byte(`"X-Agents-Cloud-Operation"`)},
		wireFile{"scripts/lab/test_m5_purge.py", []byte(`'spiffe://agents-cloud/nodes/'`)},
		// Frozen hashed separators and other classes are not wire identifiers.
		wireFile{"internal/previeworigin/policy.go", []byte(`"agents-cloud-preview-origin-v1" "agents-cloud/preview-session/v1" "agents-cloud/terminal-ticket/v1"`)},
		wireFile{"internal/guestfilestream/recovery_linux.go", []byte(`".agents-cloud-file-stream-quarantine" ".agents-cloud-file-stream"`)},
		wireFile{"scripts/lab/build-desktop-rootfs.sh", []byte(`--unit="agents-cloud-desktop-image-${run}"`)},
		wireFile{"internal/localhelper/runtime_snapshot_export.go", []byte(`"X-Agents-Chunk-Sha256"`)},
		wireFile{"internal/guestprotocol/pty_cgroup_linux_test.go", []byte(`"x-agents-cloud-pty-" + id + ".scope"`)},
		wireFile{"internal/httpapi/server.go", []byte(`"agents-cloud-developer"`)},
	)); len(p) != 0 {
		t.Fatalf("a skipped, frozen, other-class or allowed name was refused: %v", p)
	}
	for name, c := range map[string]struct {
		files []wireFile
		want  string
	}{
		"browser subprotocol": {base(wireFile{"internal/httpapi/terminal_controller.js", []byte(`this.socketFactory(url, "agents-cloud-terminal-v1")`)}), "old subprotocol"},
		"relay subprotocol":   {base(wireFile{"internal/previewrelay/protocol.go", []byte(`const DataProtocol = "agents-cloud-node-preview-data-v1"`)}), "old subprotocol"},
		"desktop data":        {base(wireFile{"internal/desktoprelay/protocol.go", []byte(`"agents-cloud-node-desktop-data-v1"`)}), "old subprotocol"},
		"file data":           {base(wireFile{"internal/filestreamrelay/protocol.go", []byte(`"agents-cloud-node-file-data-v2"`)}), "old subprotocol"},
		"helper upgrade":      {base(wireFile{"internal/localhelper/preview.go", []byte(`const previewUpgrade = "agents-cloud-preview-v1"`)}), "old subprotocol"},
		"request header":      {base(wireFile{"internal/telemetry/correlation.go", []byte(`const RequestHeader = "X-Agents-Cloud-Request"`)}), "old header"},
		"lower-case header":   {base(wireFile{"scripts/lab/checkpoint_resume_probe.py", []byte(`CAUSE = 'x-agents-cloud-failure-cause'`)}), "old header"},
		"refusals header":     {base(wireFile{"internal/noderelay/noderelay.go", []byte(`"Agents-Cloud-Relay-Refusals"`)}), "old header"},
		"session cookie":      {base(wireFile{"internal/userclient/client.go", []byte(`return "__Host-agents-cloud"`)}), "old cookie"},
		"preview cookie":      {base(wireFile{"internal/previewgateway/sec08_test.go", []byte(`"__HOST-AGENTS-CLOUD-PREVIEW=a"`)}), "old cookie"},
		"dev cookie":          {base(wireFile{"internal/httpapi/server.go", []byte(`h.cookie = "agents-cloud-dev"`)}), "old dev cookie"},
		"node identity":       {base(wireFile{"internal/enrollment/store.go", []byte(`"spiffe://agents-cloud/nodes/"+newID`)}), "old node identity"},
		"node CA":             {base(wireFile{"internal/nodepki/pki.go", []byte(`CommonName: "Agents Cloud node CA"`)}), "old node CA"},
		"audit setting":       {base(wireFile{"internal/audit/record.go", []byte(`set_config('agents_cloud.audit_head','held',true)`)}), "old audit setting"},
		"live doc":            {base(wireFile{"docs/operator/diagnostics.md", []byte("quote `X-Agents-Cloud-Request`")}), "old header"},
		"allowed elsewhere":   {base(wireFile{"docs/security/threat-model.md", []byte("`X-Agents-Cloud-Operation`")}), "old header"},
		"allowed other name":  {base(wireFile{"docs/control-plane-compose.md", []byte("COMPOSE_PROJECT_NAME=agents-cloud-dev\n`__Host-agents-cloud`")}), "old cookie"},
		"stale allowlist":     {[]wireFile{{"internal/userclient/client.go", []byte(`"__Host-shapebox"`)}}, "is gone"},
	} {
		if p := checkWireIdentifiers(c.files); len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: got %v, want a refusal containing %q", name, p, c.want)
		}
	}
}
