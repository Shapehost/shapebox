//go:build linux

package m5purge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/m3teardown"
)

// TestEndToEndOnRealR4Archives runs the purge on teardown states and anchors
// that r4's own code wrote and applied (internal/m3teardown
// TestExportM5ArchivesForPurge, both the success path and the abandon
// mode):
//
//	d=$(mktemp -d); M5PURGE_EXPORT=$d go test -run TestExportM5ArchivesForPurge ./internal/m3teardown && \
//	  M5PURGE_EXPORT=$d go test -run TestEndToEnd ./internal/m5purge
//
// It checks that r4's archive layout is the one the purge derives (the lab
// archive digest, the renamed trees, the anchors), that exactly the
// allowlisted secrets are removed and every other path is unchanged, and
// that the lab copy's identity.json is among them.
func TestEndToEndOnRealR4Archives(t *testing.T) {
	dir := os.Getenv("M5PURGE_EXPORT")
	if dir == "" {
		t.Skip("M5PURGE_EXPORT not set")
	}
	t.Cleanup(func() { m3teardown.Use(m3teardown.Current) })
	for _, mode := range []string{"success", "abandon"} {
		t.Run(mode, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(dir, mode+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var b struct {
				Installation   m3teardown.Installation `json:"installation"`
				Abandon        string                  `json:"abandon"`
				ManifestSHA256 string                  `json:"manifest_sha256"`
				ReceiptSHA256  string                  `json:"receipt_sha256"`
				JournalSHA256  string                  `json:"journal_sha256"`
				DumpSHA256     string                  `json:"dump_sha256"`
				LabArchive     m3teardown.LabArchive   `json:"lab_archive"`
				Archived       map[string]string       `json:"archived"`
			}
			if err = json.Unmarshal(raw, &b); err != nil {
				t.Fatal(err)
			}
			in := b.Installation
			td := &Teardown{Name: "export-" + mode, Report: "r4 fixture", Install: &in, Abandon: b.Abandon, ManifestSHA256: b.ManifestSHA256,
				ReceiptSHA256: b.ReceiptSHA256, JournalSHA256: b.JournalSHA256, DumpSHA256: b.DumpSHA256, Archived: b.Archived,
				LabArchive: LabArchive{SHA256: b.LabArchive.InventorySHA256, Files: b.LabArchive.Files, Dirs: b.LabArchive.Dirs, Bytes: b.LabArchive.Bytes}}
			f := &fixture{t: t, host: Identity{m3teardown.Hostname, m3teardown.VMUUID, in.BootID}, fstype: map[string]int64{}, in: &in}
			f.env = testEnv(filepath.Join(dir, mode), f)
			f.env.Teardown = td
			for _, p := range AnchorParents {
				os.MkdirAll(f.p(p.Dir), 0o755)
			}
			f.mk(d(".", 0, 0, 0o700), td.Stage())
			// The lab archive is where the purge expects it, and r4's digest
			// is the purge's labDigest of the copy.
			live := f.inv(AnchorsOf(in.Name)[3] + "/" + labFS)
			if b.LabArchive.Target != AnchorsOf(in.Name)[3]+"/"+labFS || labDigest(live) != b.LabArchive.InventorySHA256 {
				t.Fatalf("r4's lab archive %s (%s) is not the purge's derivation %s", b.LabArchive.Target, b.LabArchive.InventorySHA256, labDigest(live))
			}
			before := f.snapshot()
			sha, p := f.mustPlan()
			classes := map[string]bool{}
			var identity bool
			for _, r := range p.Removals {
				classes[r.Class] = true
				identity = identity || r.Path == AnchorsOf(in.Name)[3]+"/"+labFS+"/service-agent/identity.json"
			}
			var got []string
			for c := range classes {
				got = append(got, c)
			}
			sort.Strings(got)
			want := []string{"bootstrap-token", "database-url", "enrollment-ticket", "execution-signing-key", "node-identity", "node-issuer-key", "server-ca-key", "server-tls-key"}
			if !reflect.DeepEqual(got, want) || !identity {
				t.Fatalf("removal classes %v (identity %v), want %v: %v", got, identity, want, removalPaths(p.Removals))
			}
			t.Logf("%s: %d removals, kept secret-like %v, kept guest data %d", mode, len(p.Removals), p.KeptSecretLike, len(p.KeptGuestData))
			rc, err := f.apply(sha)
			if err != nil {
				t.Fatal(err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), removalPaths(p.Removals))
			if len(rc.Removed) != len(p.Removals) || !rc.TeardownStateUnchanged {
				t.Fatalf("receipt %+v", rc)
			}
			for _, r := range rc.Removed {
				if strings.Contains(r.Path, "/install-tool/") || strings.HasSuffix(r.Path, ".pub") {
					t.Fatalf("removed %s", r.Path)
				}
			}
		})
	}
}
