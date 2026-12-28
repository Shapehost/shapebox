package releasebuild

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the source records before packaging. Recompute the README hash
// so failures cannot come from an unrelated file digest mismatch.
func TestBrowserVersionEvidence(t *testing.T) {
	for _, scenario := range []string{
		"valid", "upstream-pako", "manifest-at-limit", "pako-at-limit",
		"manifest-trailer", "duplicate-file", "duplicate-field", "wrong-case",
		"wrong-package", "malformed-version", "extra-file", "large-manifest",
		"novnc-version", "novnc-source", "novnc-archive", "empty-archive", "dot-alias", "parent-alias", "sibling-payload",
		"no-patch", "duplicate-patch", "other-patch", "missing-payload", "blank-description", "wrong-upstream-hash", "wrong-patched-hash",
		"duplicate-provenance", "provenance-trailer", "multiple-pako", "partial-pako", "large-pako",
		"bare-pako", "wrong-upstream", "missing-period", "prefixed-pako",
	} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			repo := filepath.Join(root, "repo")
			newSupplyFixture(t, root, repo)
			dir := filepath.Join(repo, "internal/httpapi/vendor")
			read := func(file string) string {
				t.Helper()
				data, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil {
					t.Fatal(err)
				}
				return string(data)
			}
			manifest := read("manifest.json")
			provenance := read("novnc/provenance.json")
			readme := read("novnc/vendor/pako/README.md")
			const limit = 64 << 10
			const upstream = "This is an ES6-modules-compatible version of\n" +
				"https://github.com/nodeca/pako, based on pako version 1.0.3.\n\nMore text.\n"
			valid := false
			switch scenario {
			case "valid":
				valid = true
			case "upstream-pako":
				valid = true
				readme = upstream
			case "manifest-at-limit":
				valid = true
				manifest += strings.Repeat(" ", limit-len(manifest))
			case "pako-at-limit":
				valid = true
				readme = upstream + strings.Repeat(" ", limit-len(upstream))
			case "manifest-trailer":
				manifest += "{}"
			case "duplicate-file":
				manifest = `{"xterm.js":{},` + manifest[1:]
			case "duplicate-field":
				manifest = strings.Replace(manifest, `"version":`, `"version":"9.9.9","version":`, 1)
			case "wrong-case":
				manifest = strings.Replace(manifest, `"package":`, `"Package":`, 1)
			case "wrong-package":
				manifest = strings.ReplaceAll(manifest, "@xterm/addon-fit", "@xterm/xterm")
			case "malformed-version":
				manifest = strings.ReplaceAll(manifest, "1.0.0", "1.0.0-extra")
			case "extra-file":
				var files map[string]vendorEntry
				if err := json.Unmarshal([]byte(manifest), &files); err != nil {
					t.Fatal(err)
				}
				files["extra.js"] = files["xterm.js"]
				data, err := json.Marshal(files)
				if err != nil {
					t.Fatal(err)
				}
				manifest = string(data)
				writeTree(t, dir, map[string]string{"extra.js": read("xterm.js")})
			case "large-manifest":
				manifest += strings.Repeat(" ", limit+1-len(manifest))
			case "novnc-version", "novnc-source", "novnc-archive", "empty-archive", "dot-alias", "parent-alias", "sibling-payload",
				"no-patch", "duplicate-patch", "other-patch", "missing-payload", "blank-description", "wrong-upstream-hash", "wrong-patched-hash":
				var prov novncProvenance
				if err := json.Unmarshal([]byte(provenance), &prov); err != nil {
					t.Fatal(err)
				}
				// Each extra name resolves to real fixture bytes with a matching
				// digest, but no such name occurs in the noVNC inventory.
				switch scenario {
				case "no-patch":
					prov.LocalPatches = nil
				case "duplicate-patch":
					prov.LocalPatches = append(prov.LocalPatches, prov.LocalPatches[0])
				case "other-patch":
					prov.LocalPatches[0].File = "LICENSE.txt"
					prov.LocalPatches[0].PatchedSHA256 = prov.Files["LICENSE.txt"]
				case "missing-payload":
					prov.LocalPatches[0].File = "missing.js"
					prov.LocalPatches[0].PatchedSHA256 = ""
				case "blank-description":
					prov.LocalPatches[0].Description = "  "
				case "wrong-upstream-hash":
					prov.LocalPatches[0].UpstreamSHA256 = strings.Repeat("a", 64)
				case "wrong-patched-hash":
					prov.LocalPatches[0].PatchedSHA256 = strings.Repeat("b", 64)
				case "novnc-version":
					prov.Version = "1.7.1"
				case "novnc-archive":
					prov.ArchiveURL = "https://api.github.com/repos/novnc/noVNC/tarball/v1.6.0"
				case "empty-archive":
					prov.ArchiveURL = ""
				case "novnc-source":
					prov.Source = "https://example.test/novnc"
				case "dot-alias":
					prov.Files["./LICENSE.txt"] = prov.Files["LICENSE.txt"]
				case "parent-alias":
					prov.Files["core/../LICENSE.txt"] = prov.Files["LICENSE.txt"]
				case "sibling-payload":
					prov.Files["../xterm.js"] = sha([]byte(read("xterm.js")))
				}
				encoded, err := json.Marshal(prov)
				if err != nil {
					t.Fatal(err)
				}
				provenance = string(encoded)
			case "duplicate-provenance":
				provenance = `{"version":"8.8.8",` + provenance[1:]
			case "provenance-trailer":
				provenance += "[]"
			case "multiple-pako":
				readme += strings.Replace(readme, "1.0.3", "1.0.4", 1)
			case "partial-pako":
				readme = strings.Replace(readme, "1.0.3", "1.0.3-extra", 1)
			case "bare-pako":
				readme = "based on pako version 1.0.3\n"
			case "wrong-upstream":
				readme = strings.Replace(upstream, "github.com/nodeca/pako", "example.org/nodeca/pako", 1)
			case "missing-period":
				readme = strings.Replace(upstream, "1.0.3.", "1.0.3", 1)
			case "prefixed-pako":
				readme = strings.Replace(upstream, "https://", "not https://", 1)
			case "large-pako":
				readme = upstream + strings.Repeat(" ", limit+1-len(upstream))
			}
			provenance = strings.Replace(provenance, sha([]byte(read("novnc/vendor/pako/README.md"))), sha([]byte(readme)), 1)
			writeTree(t, dir, map[string]string{"manifest.json": manifest, "novnc/provenance.json": provenance, "novnc/vendor/pako/README.md": readme})
			got, err := vendoredComponents(repo)
			if valid {
				if err != nil || len(got) != 4 {
					t.Fatal("valid records refused", err)
				}
				versions := make(map[string]string)
				for _, c := range got {
					versions[c.Name] = c.Version
				}
				want := map[string]string{"@xterm/xterm": "1.0.0", "@xterm/addon-fit": "1.0.0", "noVNC": "1.7.0", "pako": "1.0.3"}
				if !maps.Equal(versions, want) {
					t.Fatalf("unexpected browser inventory %v", versions)
				}
				return
			}
			var invalid *SupplyChainError
			if !errors.As(err, &invalid) || got != nil {
				t.Fatalf("expected refusal without inventory, got %d components and %v", len(got), err)
			}
		})
	}
}

func TestVendoredBrowserVersionEvidence(t *testing.T) {
	components, err := vendoredComponents(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range components {
		if c.Name == "pako" {
			if c.Version != "1.0.3" || c.Source != "https://github.com/nodeca/pako" {
				t.Fatalf("review changed pako attribution: %s %s", c.Source, c.Version)
			}
			return
		}
	}
	t.Fatal("missing bundled pako")
}
