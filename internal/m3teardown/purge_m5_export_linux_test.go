//go:build linux

package m3teardown

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestExportM5ArchivesForPurge runs only when M5PURGE_EXPORT names a
// directory (internal/m5purge's end-to-end test). It applies r4 to this
// package's own M5 fixtures, the success path, the abandon mode (W3c,
// revoked, drop), the W5 abandon mode in its dead node form (the M-B
// shape: handoff stage, exact delivery stage, CP-only revoke) and the
// w3pp-e4-cold accept-loss route (the M-C shape: no lab filesystem archive,
// the image removed unattached) and the w5ppp-i5 abandon mode (the M-D
// shape: the transition launch's records, the target jail's payload copies
// verified in place, the staged allocation released at 02n), and renames
// each applied root, inodes intact, to
// $M5PURGE_EXPORT/<mode>, with <mode>.json holding what the purge binds: the
// fixture's Installation and the values a teardown report gives (manifest,
// receipt file, journal, dump, lab archive, archived inventories). So the
// purge reads a teardown state and anchors written by r4's code, not by a
// hand fixture. Test-only: the r4 binary is unchanged.
func TestExportM5ArchivesForPurge(t *testing.T) {
	dir := os.Getenv("M5PURGE_EXPORT")
	if dir == "" {
		t.Skip("M5PURGE_EXPORT not set")
	}
	for _, mode := range []string{"success", "abandon", "abandon-w5-dead", "cold-loss", "abandon-w5ppp"} {
		t.Run(mode, func(t *testing.T) {
			// The package's TestMain runs every test once per M3
			// installation; the M5 fixtures select their own, so one
			// export is enough.
			if _, err := os.Lstat(filepath.Join(dir, mode)); err == nil {
				t.Skip("already exported")
			}
			var env *Env
			var sha string
			var r *Receipt
			var err error
			switch mode {
			case "cold-loss":
				cf := newLossFixture(t)
				sha, _ = cf.mustPlanCold()
				r, err = cf.apply(sha)
				env = cf.env
			case "abandon-w5ppp":
				wf := newM5W5pppAbandonFixture(t)
				sha = wf.mustPlanAbandon()
				r, err = wf.apply(sha)
				env = wf.env
			case "abandon", "abandon-w5-dead":
				af := (*m5AbandonFixture)(nil)
				if mode == "abandon" {
					af = newM5AbandonFixture(t)
				} else {
					af = newDeadNodeFixture(t)
				}
				sha = af.mustPlanAbandon()
				r, err = af.apply(sha)
				env = af.env
			default:
				mf := newM5Fixture(t)
				sha = mf.mustPlan()
				r, err = mf.apply(sha)
				env = mf.env
			}
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(env.path(StateDir + "/" + receiptName))
			if err != nil {
				t.Fatal(err)
			}
			archived := map[string]string{}
			for _, a := range r.Archived {
				if a.Present {
					archived[a.Target] = a.InventorySHA256
				}
			}
			abandon := ""
			if m5Abandon() != nil {
				abandon = m5Abandon().Name
			}
			b, err := json.Marshal(map[string]any{"installation": selected, "abandon": abandon, "manifest_sha256": sha, "receipt_sha256": digest(raw),
				"journal_sha256": r.InstallJournalSHA256, "dump_sha256": r.DatabaseDump.SHA256, "lab_archive": r.M5.LabArchive, "archived": archived,
				"boot_id": r.BootID, "helper_close": r.M5.HelperClose, "run_sshd_recreated": r.M5.RunSSHDRecreated, "running_services_added": r.RunningServicesAdded})
			if err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(dir, mode)
			if err = os.Rename(env.Root, dst); err != nil {
				t.Fatalf("export (same filesystem required): %v", err)
			}
			if err = os.WriteFile(dst+".json", b, 0o600); err != nil {
				t.Fatal(err)
			}
		})
	}
}
