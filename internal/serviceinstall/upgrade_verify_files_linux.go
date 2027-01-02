package serviceinstall

import (
	"maps"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The caller authenticates the original installation, checkpoint, plan and
// journal, hashes both releases and holds the scans across the health review.
// The final receipt entry is the staged candidate. The restored executable
// retains its original identity independently of the receipt.
func verifyRebootFiles(proof upgradeHistoricalProof, plan upgradeJournalPlan, c rebootCheckpoint, receipt upgradegrant.RebootRollbackReceipt, records map[string]string, forms upgradeFormScan, releases interruptedReleaseStamps) error {
	p, b, pins := proof.Installed, plan.Binding, c.Files
	if !receipt.Valid() || plan.Authorization.Payload.Class != "ii" || len(records) != 10 ||
		records["swapped.json"] == "" || records["rollback_intent.json"] == "" || records["receipt.json"] == "" ||
		p.Forwarding != nil || p.Config.ManagedIPv4Forwarding || p.Config.ResourceEnvelope ||
		proof.Generation.ResourceEnvelope != nil || p.Config.Installer.EnableService ||
		p.Digest != b.FromPlanSHA256 || p.Agent.SHA256 != proof.Generation.HelperSHA256 ||
		p.Agent.SHA256 == b.TargetAgentSHA256 || receipt.Evidence.ToManifestSHA256 != b.ManifestSHA256 {
		return ErrRecoveryRequired
	}
	if !releases.targetPresent || releases.parents != pins.Parents || releases.installed != pins.Source || releases.target != pins.Target ||
		pins.Source[1].Size != installedUpgradeAgentSize(p) || pins.Target[1].Size != b.TargetAgentSize {
		return ErrRecoveryRequired
	}
	initial := upgradeInitialInstall{Plan: c.InitialPlan, HelperPreflight: c.Preflight}
	if _, err := compareUpgradeFileRecords(proof, records, initial, forms.files[0], forms.files[1], true); err != nil ||
		!maps.Equal(forms.files[0], forms.files[1]) || !matchesReceiptForms(receipt.Evidence.Files, forms) {
		return ErrRecoveryRequired
	}
	agent := receipt.Evidence.Files[3]
	if agent.SHA256 != b.TargetAgentSHA256 || agent.Device != pins.Target[1].Dev || agent.Inode != pins.Target[1].Ino {
		return ErrRecoveryRequired
	}

	// Restoration renames a fresh file over each candidate. Directory
	// metadata can change, while the backup directory and files stay exact.
	same := func(a, b upgradeJournalStamp) bool { return a.Dev == b.Dev && a.Ino == b.Ino }
	if len(forms.stamps[0]) != 3 || forms.dirs[0] != pins.Backups[0] || !same(forms.dirs[1], pins.Live[0]) ||
		!same(forms.dirs[2], pins.Config) || pins.Backups[4] != (upgradeJournalStamp{}) || pins.Live[4] != (upgradeJournalStamp{}) {
		return ErrRecoveryRequired
	}
	seen := make(map[[2]uint64]bool)
	distinct := func(st upgradeJournalStamp) bool {
		key := [2]uint64{st.Dev, st.Ino}
		if st.Dev == 0 || st.Ino == 0 || seen[key] {
			return false
		}
		seen[key] = true
		return true
	}
	for _, dirs := range [][3]upgradeJournalStamp{forms.dirs, releases.parents} {
		for _, dir := range dirs {
			if !distinct(dir) {
				return ErrRecoveryRequired
			}
		}
	}
	for _, pair := range [][2]upgradeJournalStamp{pins.Source, pins.Target} {
		if !distinct(pair[0]) || !distinct(pair[1]) || pair[1].Size <= 0 || pair[1].Size > 512<<20 {
			return ErrRecoveryRequired
		}
	}
	// The checkpoint orders node, helper and preflight, unlike the sorted
	// receipt. Check the original and restored files by fixed names.
	for i, path := range [...]string{unitPath(nodeUnitName), unitPath(helperUnitName), configRoot + "/preflight.json"} {
		backup, restored, swapped := forms.stamps[0][path], forms.stamps[1][path], pins.Live[i+1]
		if !distinct(backup) || !distinct(restored) || backup != pins.Backups[i+1] ||
			backup.Size != int64(len(forms.files[0][path].body)) || swapped.Ino == 0 || swapped.Size <= 0 ||
			restored.Dev != swapped.Dev || restored.Ino == swapped.Ino {
			return ErrRecoveryRequired
		}
	}
	return nil
}
