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

	"github.com/shapehost/shapebox/internal/m3teardown"
)

// TestEndToEndOnRealR4Archives runs the purge on teardown states and anchors
// that r4's own code wrote and applied (internal/m3teardown
// TestExportM5ArchivesForPurge: the success path, the W3c abandon mode, the
// W5 abandon mode in its dead node form, the M-B shape, and the w3pp-e4-cold
// accept-loss route, the M-C shape):
//
//	d=$(mktemp -d); M5PURGE_EXPORT=$d go test -run TestExportM5ArchivesForPurge ./internal/m3teardown && \
//	  M5PURGE_EXPORT=$d go test -run TestEndToEnd ./internal/m5purge
//
// It checks that r4's archive layout is the one the purge derives (the lab
// archive digest, the renamed trees, the anchors), that exactly the
// allowlisted secrets are removed and every other path is unchanged, and
// that the lab copy's identity.json is among them. The M-B shape is bound
// with MB's own exact rows re-read for the export (its removal set and kept
// names verbatim: r4's W5 fixture is the m5-20261122 installation; the lab
// exceptions from the export's receipt, whose bytes are the fixture's), so
// r4's real W5 archive layout derives exactly the reviewed removal set. The
// M-C shape is bound likewise with MC's exact rows (r4's cold fixture is the
// m5-20261127 installation) and a Loss built from the export's receipt: no
// lab archive exists, the data anchor holds only its owner record, and the
// removals are exactly MC's eight, none in the lab filesystem. The M-D
// shape (r4's w5ppp-i5 fixture is the m5-20261130 installation, with the
// real owner and transition operation) is bound with MD's removal set,
// kept names and required lab files verbatim, and the lab exceptions from
// the export's receipt: the transition's prepared record and the release
// record 02n wrote are in r4's lab copy, and the target jail's
// checkpoint-memory.bin is verified in place. The success path (r4's
// success fixture is the W2⁗ install m5-20261204, with the N1 console tail)
// is bound with W6's removal set and kept names verbatim and the lab
// exceptions from the export's receipt: r4's own archive derives exactly
// the reviewed nine, and the archived console tail (helper-console) is kept
// unchanged.
func TestEndToEndOnRealR4Archives(t *testing.T) {
	dir := os.Getenv("M5PURGE_EXPORT")
	if dir == "" {
		t.Skip("M5PURGE_EXPORT not set")
	}
	t.Cleanup(func() { m3teardown.Use(m3teardown.Current) })
	for _, mode := range []string{"success", "abandon", "abandon-w5-dead", "cold-loss", "abandon-w5ppp"} {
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
				BootID         string                  `json:"boot_id"`
				HelperClose    string                  `json:"helper_close"`
				RunSSHD        []string                `json:"run_sshd_recreated"`
				Services       []string                `json:"running_services_added"`
			}
			if err = json.Unmarshal(raw, &b); err != nil {
				t.Fatal(err)
			}
			in := b.Installation
			td := &Teardown{Name: "export-" + mode, Report: "r4 fixture", Install: &in, Abandon: b.Abandon, ManifestSHA256: b.ManifestSHA256,
				ReceiptSHA256: b.ReceiptSHA256, JournalSHA256: b.JournalSHA256, DumpSHA256: b.DumpSHA256, Archived: b.Archived,
				LabArchive: LabArchive{SHA256: b.LabArchive.InventorySHA256, Files: b.LabArchive.Files, Dirs: b.LabArchive.Dirs, Bytes: b.LabArchive.Bytes}}
			if mode == "abandon-w5-dead" {
				if in.Name != MB.Archive() || b.Abandon != MB.Abandon || len(b.Archived) != len(MB.Archived) {
					t.Fatalf("the W5 export is not the M-B installation: %s %s %d", in.Name, b.Abandon, len(b.Archived))
				}
				for target := range MB.Archived {
					if _, ok := b.Archived[target]; !ok {
						t.Fatalf("r4's W5 archive lacks the bound target %s", target)
					}
				}
				var want []string
				for _, sp := range MB.Exact.SpecialFiles {
					want = append(want, sp.Path)
				}
				var got []string
				for _, sp := range b.LabArchive.SpecialNotCopied {
					got = append(got, sp.Path)
				}
				if len(b.LabArchive.VerifiedInPlace) != len(MB.Exact.VerifiedInPlace) || len(got) == 0 {
					t.Fatalf("r4's W5 lab exceptions: %d verified, specials %v (M-B: %v)", len(b.LabArchive.VerifiedInPlace), got, want)
				}
				for k := range MB.Exact.VerifiedInPlace {
					if _, ok := b.LabArchive.VerifiedInPlace[k]; !ok && !strings.HasPrefix(k, "linux-images/") {
						t.Fatalf("r4's W5 archive did not verify %s in place", k)
					}
				}
				td.Exact = &Exact{VerifiedInPlace: b.LabArchive.VerifiedInPlace, SpecialFiles: b.LabArchive.SpecialNotCopied,
					Removals: MB.Exact.Removals, KeptSecretLike: MB.Exact.KeptSecretLike}
			}
			if mode == "abandon-w5ppp" {
				if in.Name != MD.Archive() || b.Abandon != MD.Abandon || len(b.Archived) != len(MD.Archived) {
					t.Fatalf("the W5‴ export is not the M-D installation: %s %s %d", in.Name, b.Abandon, len(b.Archived))
				}
				for target := range MD.Archived {
					if _, ok := b.Archived[target]; !ok {
						t.Fatalf("r4's W5‴ archive lacks the bound target %s", target)
					}
				}
				if len(b.LabArchive.VerifiedInPlace) != len(MD.Exact.VerifiedInPlace) || len(b.LabArchive.SpecialNotCopied) == 0 {
					t.Fatalf("r4's W5‴ lab exceptions: %d verified, %d specials", len(b.LabArchive.VerifiedInPlace), len(b.LabArchive.SpecialNotCopied))
				}
				for k := range MD.Exact.VerifiedInPlace {
					if _, ok := b.LabArchive.VerifiedInPlace[k]; !ok && !strings.HasPrefix(k, "linux-images/") {
						t.Fatalf("r4's W5‴ archive did not verify %s in place", k)
					}
				}
				td.Exact = &Exact{VerifiedInPlace: b.LabArchive.VerifiedInPlace, SpecialFiles: b.LabArchive.SpecialNotCopied,
					Removals: MD.Exact.Removals, KeptSecretLike: MD.Exact.KeptSecretLike, RequiredLabFiles: MD.Exact.RequiredLabFiles}
			}
			if mode == "success" {
				if in.Name != W6.Archive() || b.Abandon != "" || len(b.Archived) != len(W6.Archived) || !in.M5.ConsoleTail {
					t.Fatalf("the success export is not the W6 installation: %s %q %d", in.Name, b.Abandon, len(b.Archived))
				}
				for target := range W6.Archived {
					if _, ok := b.Archived[target]; !ok {
						t.Fatalf("r4's success archive lacks the bound target %s", target)
					}
				}
				if len(b.LabArchive.SpecialNotCopied) != 0 || len(b.LabArchive.VerifiedInPlace) == 0 {
					t.Fatalf("r4's success lab exceptions: %d verified, %d specials", len(b.LabArchive.VerifiedInPlace), len(b.LabArchive.SpecialNotCopied))
				}
				td.Exact = &Exact{VerifiedInPlace: b.LabArchive.VerifiedInPlace, Removals: W6.Exact.Removals, KeptSecretLike: W6.Exact.KeptSecretLike}
			}
			loss := mode == "cold-loss"
			if loss {
				if in.Name != MC.Archive() || b.Abandon != MC.Abandon || len(b.Archived) != len(MC.Archived) || !acceptLoss(&in) {
					t.Fatalf("the cold export is not the M-C installation: %s %s %d", in.Name, b.Abandon, len(b.Archived))
				}
				for target := range MC.Archived {
					if _, ok := b.Archived[target]; !ok {
						t.Fatalf("r4's accept-loss archive lacks the bound target %s", target)
					}
				}
				la := b.LabArchive
				if la.NotArchived != in.M5.Image || la.Target != "" || la.Files != 0 || la.InventorySHA256 != "" || len(la.VerifiedInPlace) != 0 || len(la.SpecialNotCopied) != 0 {
					t.Fatalf("r4's accept-loss lab record %+v", la)
				}
				td.LabArchive = LabArchive{}
				td.Loss = &Loss{Image: la.NotArchived, DecisionSHA256: la.LossDecisionSHA256, BootID: b.BootID, HelperClose: b.HelperClose,
					RunSSHDRecreated: append([]string{}, b.RunSSHD...), RunningServicesAdded: append([]string{}, b.Services...)}
				td.Exact = &Exact{VerifiedInPlace: map[string]string{}, Removals: MC.Exact.Removals, KeptSecretLike: MC.Exact.KeptSecretLike}
			}
			f := &fixture{t: t, host: Identity{m3teardown.Hostname, m3teardown.VMUUID, in.BootID}, fstype: map[string]int64{}, in: &in}
			f.env = testEnv(filepath.Join(dir, mode), f)
			f.env.Teardown = td
			for _, p := range AnchorParents {
				os.MkdirAll(f.p(p.Dir), 0o755)
			}
			f.mk(d(".", 0, 0, 0o700), td.Stage())
			if loss {
				// No lab archive: the data anchor holds its owner record only.
				if names, err := readNames(f.p(AnchorsOf(in.Name)[3])); err != nil || !reflect.DeepEqual(names, []string{teardownAnchorOwner}) {
					t.Fatalf("r4's accept-loss data anchor holds %v (%v)", names, err)
				}
			} else {
				// The lab archive is where the purge expects it, and r4's digest
				// is the purge's labDigest of the copy.
				live := f.inv(AnchorsOf(in.Name)[3] + "/" + labFS)
				if b.LabArchive.Target != AnchorsOf(in.Name)[3]+"/"+labFS || labDigest(live) != b.LabArchive.InventorySHA256 {
					t.Fatalf("r4's lab archive %s (%s) is not the purge's derivation %s", b.LabArchive.Target, b.LabArchive.InventorySHA256, labDigest(live))
				}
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
			if loss {
				// The node identity went with the image.
				want = []string{"bootstrap-token", "database-url", "enrollment-ticket", "execution-signing-key", "node-issuer-key", "server-ca-key", "server-tls-key"}
				identity = !identity
				if len(p.Removals) != len(MC.Exact.Removals) || p.Teardown.LabNotArchived != in.M5.Image || len(p.KeptGuestData) != 0 {
					t.Fatalf("accept-loss plan: %v, not archived %q, kept guest data %v", removalPaths(p.Removals), p.Teardown.LabNotArchived, p.KeptGuestData)
				}
			}
			if !reflect.DeepEqual(got, want) || !identity {
				t.Fatalf("removal classes %v (identity %v), want %v: %v", got, identity, want, removalPaths(p.Removals))
			}
			if mode == "abandon-w5ppp" {
				if len(p.Removals) != len(MD.Exact.Removals) || len(p.RequiredLabFiles) != 2 {
					t.Fatalf("W5‴ plan: %v, required %+v", removalPaths(p.Removals), p.RequiredLabFiles)
				}
				if _, ok := p.Teardown.LabSkipped[launchMemory(td)]; !ok {
					t.Fatalf("r4 did not verify the target jail's checkpoint-memory.bin in place: %v", p.Teardown.LabSkipped)
				}
			}
			t.Logf("%s: %d removals, kept secret-like %v, kept guest data %d", mode, len(p.Removals), p.KeptSecretLike, len(p.KeptGuestData))
			rc, err := f.apply(sha)
			if err != nil {
				t.Fatal(err)
			}
			f.assertOnlyRemoved(before, f.snapshot(), removalPaths(p.Removals))
			if mode == "success" {
				// The kept console tail: in the anchor before and after, unchanged.
				tail := AnchorsOf(in.Name)[2] + "/helper-console"
				if inv := before[AnchorsOf(in.Name)[2]]; len(inv) == 0 || inv["helper-console/console"].Kind != "dir" {
					t.Fatalf("r4's success archive holds no console tail at %s", tail)
				}
				for _, r := range p.Removals {
					if strings.HasPrefix(r.Path, tail+"/") {
						t.Fatalf("console tail removal %s", r.Path)
					}
				}
			}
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
