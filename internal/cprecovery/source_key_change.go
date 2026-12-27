package cprecovery

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// SourceKeyChange identifies a proposed receipt replacement for independent
// review. Preparing it changes neither the installed pin nor the running trust.
type SourceKeyChange struct {
	PreviousSHA256 string `json:"previous_receipt_sha256"`
	ProposedSHA256 string `json:"proposed_receipt_sha256"`
	SourceKeyID    string `json:"source_execution_key_id"`
}

// PrepareSourceKeyCompromise is offline. The normal startup gate must still
// verify the database when an operator installs the reviewed path and pin.
func PrepareSourceKeyCompromise(cfg config.Config, output string) (SourceKeyChange, error) {
	reject := func(reason string) (SourceKeyChange, error) {
		return SourceKeyChange{}, refuse("source_execution_key", reason)
	}
	if cfg.Validate() != nil || !hex64.MatchString(cfg.RecoveryReceiptSHA256) {
		return reject("a valid installation configuration with a pinned receipt is required")
	}
	r, err := LoadConfiguredReceipt(cfg)
	if err != nil || r.Format != receiptFormatV2 || r.Mode != ModeFenced || r.SourceExecutionKey != SourceExecutionKeyRetained || r.SourceKeys == nil {
		return reject("expected a completed pinned fenced restore with a retained signer")
	}
	source := r.SourceKeys.ExecutionSigningPublicKey
	id := executiongrant.KeyIDFor(source)
	if id == "" || slices.Contains(cfg.ExecutionRetiredPublicKeys, source) {
		return reject("source signer must be valid and absent from the configured retired keys")
	}
	_, before, err := loadInstallationAuthority(cfg)
	if err != nil || !before.recordedRetired(source) {
		return reject("installed authority does not match the retained receipt")
	}
	r.SourceExecutionKey = SourceExecutionKeyCompromised
	raw, err := privateJSON(r)
	if err != nil || len(raw) > 1<<20 {
		return reject("cannot encode replacement receipt")
	}
	proposed := cfg
	proposed.RecoveryReceiptFile = output
	proposed.RecoveryReceiptSHA256 = sha256Hex(raw)
	if proposed.Validate() != nil || reservedReceiptPath(cfg, output) || r.CheckConfig(proposed) != nil {
		return reject("provide a distinct valid receipt output path")
	}
	before.ExcludedSignerSPKIs, err = r.excludedSigners()
	if err != nil {
		return reject("cannot preserve the complete signer exclusion history")
	}
	if err = createPrivateFile(output, raw); err != nil {
		return reject("cannot create new protected receipt, preserve any existing file")
	}
	_, after, err := loadInstallationAuthority(proposed)
	keys := strings.Split(before.RetiredExecutionKeys, ",")
	before.RetiredExecutionKeys = strings.Join(slices.DeleteFunc(keys, func(k string) bool { return k == source }), ",")
	if err != nil || before != after || after.recordedRetired(source) {
		return reject("output verification failed, leave the original configuration unchanged")
	}
	return SourceKeyChange{PreviousSHA256: cfg.RecoveryReceiptSHA256, ProposedSHA256: proposed.RecoveryReceiptSHA256, SourceKeyID: id}, nil
}

// Exclusive creation protects existing files. Also reserve absent installation
// inputs, including paths reached through a different name for the parent.
func reservedReceiptPath(c config.Config, output string) bool {
	paths := []string{c.RecoveryReceiptFile, c.DatabaseURLFile, c.MigrationDatabaseURLFile, c.TLSCertFile, c.TLSKeyFile, c.ExecutionSigningKeyFile, c.NodeCACertFile, c.NodeCAKeyFile}
	paths = append(paths, c.NodeCAVerifyCertFiles...)
	if c.OIDC != nil {
		paths = append(paths, c.OIDC.ClientSecretFile)
	}
	if c.Preview != nil {
		paths = append(paths, c.Preview.TLSCertFile, c.Preview.TLSKeyFile)
	}
	dir, err := os.Stat(filepath.Dir(output))
	if err != nil {
		return true
	}
	for _, p := range paths {
		if p == "" || !strings.EqualFold(filepath.Base(p), filepath.Base(output)) {
			continue
		}
		parent, err := os.Stat(filepath.Dir(p))
		if filepath.Clean(p) == output || (err == nil && os.SameFile(dir, parent)) {
			return true
		}
	}
	return false
}
