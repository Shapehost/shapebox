package releasebuild

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the source records before packaging. Recompute the README hash
// so failures cannot come from an unrelated file digest mismatch.
func TestBrowserVersionEvidence(t *testing.T) {
	for _, fault := range []string{
		"valid", "manifest-trailer", "duplicate-file", "duplicate-field", "wrong-case",
		"wrong-package", "malformed-version", "extra-file", "large-manifest",
		"duplicate-provenance", "provenance-trailer", "multiple-pako", "partial-pako", "large-pako",
	} {
		t.Run(fault, func(t *testing.T) {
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
			switch fault {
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
				manifest += strings.Repeat(" ", 65536)
			case "duplicate-provenance":
				provenance = `{"version":"8.8.8",` + provenance[1:]
			case "provenance-trailer":
				provenance += "[]"
			case "multiple-pako":
				readme += strings.Replace(readme, "1.0.3", "1.0.4", 1)
			case "partial-pako":
				readme = strings.Replace(readme, "1.0.3", "1.0.3-extra", 1)
			case "large-pako":
				readme += strings.Repeat(" ", 65536)
			}
			provenance = strings.Replace(provenance, sha([]byte(read("novnc/vendor/pako/README.md"))), sha([]byte(readme)), 1)
			writeTree(t, dir, map[string]string{"manifest.json": manifest, "novnc/provenance.json": provenance, "novnc/vendor/pako/README.md": readme})
			got, err := vendoredComponents(repo)
			if fault == "valid" {
				if err != nil || len(got) != 4 {
					t.Fatal("valid records refused", err)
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
