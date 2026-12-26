package serviceinstall

import "github.com/shapehost/shapebox/internal/upgradegrant"

// The caller verifies the root-owned 0555 executable against the signed
// target and measures the running generation. Compare the receipt with the
// live side of the protected scan only. No receipt path selects a file to open.
func compareCompletionFiles(receipt upgradeJournalReceipt, target upgradeJournalStamp, first upgradeFormScan, generation, targetSHA256 string) error {
	if !matchesCompletionAgent(receipt, target, targetSHA256) || receipt.Completion.ToGenerationSHA256 != generation ||
		!matchesReceiptForms(receipt.Completion.Files, first) {
		return ErrRecoveryRequired
	}
	return nil
}

// A later rollback can restore the service files under fresh inodes.
// The installed executable must still be the one selected by completion.
func matchesCompletionAgent(receipt upgradeJournalReceipt, target upgradeJournalStamp, targetSHA256 string) bool {
	if !receipt.ValidCompletion() || target.Size <= 0 || target.Size > 512<<20 || !validHash(targetSHA256) {
		return false
	}
	files := receipt.Completion.Files
	agent := upgradegrant.ReceiptFile{
		Path: releaseRoot + "/releases/" + targetSHA256 + "/node-agent", SHA256: targetSHA256,
		Device: target.Dev, Inode: target.Ino, Mode: 0555,
	}
	// The receipt requires sorted, distinct paths. The /opt release is
	// last, after the exact /etc inventory (including forwarding if used).
	return files[len(files)-1] == agent
}

// The enclosing receipt validator has already established file order,
// unique identities and the final agent entry.
func matchesReceiptForms(files []upgradegrant.ReceiptFile, first upgradeFormScan) bool {
	live, stamps := first.files[1], first.stamps[1]
	if len(files) != len(live)+1 || len(stamps) != len(live) {
		return false
	}
	for _, file := range files[:len(files)-1] {
		body, ok := live[file.Path]
		stamp, pinned := stamps[file.Path]
		if !ok || !pinned || len(body.body) == 0 || len(body.body) > maxJSON || stamp.Size != int64(len(body.body)) ||
			stamp.Dev != file.Device || stamp.Ino != file.Inode || body.mode != file.Mode ||
			body.uid != file.UID || body.gid != file.GID || hash([]byte(body.body)) != file.SHA256 {
			return false
		}
	}
	return true
}
