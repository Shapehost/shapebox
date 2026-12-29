package cprecovery

import "github.com/shapehost/shapebox/internal/config"

// pinBackupReceipt pins a legacy unpinned receipt for this attempt only.
// The supplied config is Backup's local copy. Explicit operator pins always
// win. LoadConfiguredReceipt checks the digest of the bytes it decodes.
func pinBackupReceipt(cfg *config.Config) (*Receipt, error) {
	if cfg.RecoveryReceiptFile == "" && cfg.RecoveryReceiptSHA256 == "" {
		return nil, nil
	}
	if cfg.RecoveryReceiptSHA256 == "" {
		raw, err := readProtected(cfg.RecoveryReceiptFile, 1<<20)
		if err != nil {
			return nil, errStartup
		}
		cfg.RecoveryReceiptSHA256 = sha256Hex(raw)
	}
	r, err := LoadConfiguredReceipt(*cfg)
	if err != nil {
		return nil, errStartup
	}
	return &r, nil
}
