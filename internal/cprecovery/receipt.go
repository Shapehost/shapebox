package cprecovery

import (
	"context"
	"database/sql"
	jsonv2 "encoding/json/v2"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/config"
)

// Receipt formats. A v1 receipt (takeover, or a fenced restore by an older
// release) names one key identity: the source's, installed on the target. A
// v2 receipt (fenced restore, OPS-05 K1) names the fresh target keys and,
// separately, the source keys the target must never load.
const (
	receiptFormat   = "agents-cloud-control-plane-restore-receipt-v1"
	receiptFormatV2 = "agents-cloud-control-plane-restore-receipt-v2"
)

// Source execution key dispositions for a fenced restore. Retained lists the
// source's execution public key as a verification-only retired key, so the
// source's retained records still verify for inspection and cleanup. A
// restore made because of a key compromise sets compromised: the key is never
// listed, and the source's retained records fail closed.
const (
	SourceExecutionKeyRetained    = "retained"
	SourceExecutionKeyCompromised = "compromised"
)

// Fencing modes. Fenced is the default: the restored installation keeps the
// metadata, gets fresh authority keys of its own, and cannot command, or be
// reached by, any node enrolled in the original. Takeover keeps node
// identities and the source keys for an original that has been fenced by
// trusted out-of-band evidence and wrote nothing after the backup.
const (
	ModeFenced   = "fenced"
	ModeTakeover = "takeover"
)

// Receipt is written last by a restore to the target configuration's
// recovery_receipt_file. The control plane refuses to start a restored
// installation unless the receipt is complete and matches its database,
// configuration and loaded keys.
type Receipt struct {
	// CleanupSyncUnconfirmed is a post-commit warning for the caller.
	// It is never part of the persisted receipt or its format.
	CleanupSyncUnconfirmed bool `json:"-"`

	Format               string                `json:"format"`
	Completed            bool                  `json:"completed"`
	FailedStage          string                `json:"failed_stage,omitempty"`
	Mode                 string                `json:"mode"`
	RestoredAt           time.Time             `json:"restored_at"`
	BackupManifestSHA256 string                `json:"backup_manifest_sha256"`
	SourceSnapshotAt     time.Time             `json:"source_snapshot_at"`
	SourceOrigin         string                `json:"source_external_origin"`
	TargetOrigin         string                `json:"target_external_origin"`
	Schema               string                `json:"schema"`
	Migrations           MigrationSummary      `json:"migrations"`
	Keys                 KeyIdentity           `json:"keys"`
	SourceKeys           *KeyIdentity          `json:"source_keys,omitempty"`
	SourceExecutionKey   string                `json:"source_execution_key,omitempty"`
	Artifacts            *ArtifactVerification `json:"artifacts,omitempty"`
	Fencing              *FencingResult        `json:"fencing,omitempty"`
	AttestationSHA256    string                `json:"attestation_sha256,omitempty"`
	Stages               []Stage               `json:"stages"`
	TotalMillis          int64                 `json:"total_ms"`
}
type MigrationSummary struct {
	Version    int64  `json:"version"`
	PlanSHA256 string `json:"plan_sha256"`
}

// FencingResult counts the rows each fencing statement changed.
type FencingResult struct {
	RevokedNodes          int64 `json:"revoked_nodes"`
	RetiredCertificates   int64 `json:"retired_node_certificates"`
	RevokedSessions       int64 `json:"revoked_auth_sessions"`
	RevokedPreviewSession int64 `json:"revoked_preview_sessions"`
	DiscardedOIDCFlows    int64 `json:"discarded_oidc_flows"`
	ExpiredBootstrap      int64 `json:"expired_bootstrap_tokens"`
	ExpiredEnrollment     int64 `json:"expired_enrollment_tickets"`
	ExpiredCertRecovery   int64 `json:"expired_certificate_recoveries"`
}

// The strict typed decode already rejected unknown and duplicate names.
// Check presence separately because a missing or null count decodes to zero.
// Early v1 receipts predate the bootstrap expiration statement.
func validReceiptCounts(raw []byte, format string) bool {
	var fields struct {
		Artifacts struct {
			References *int   `json:"references"`
			Verified   *int   `json:"verified"`
			LogicalMiB *int64 `json:"logical_mib"`
			Millis     *int64 `json:"duration_ms"`
		} `json:"artifacts"`
		Fencing map[string]*int64 `json:"fencing"`
	}
	if jsonv2.Unmarshal(raw, &fields) != nil {
		return false
	}
	a := fields.Artifacts
	if a.References == nil || a.Verified == nil || a.LogicalMiB == nil || a.Millis == nil {
		return false
	}
	if *a.LogicalMiB < 0 || *a.Millis < 0 || (*a.References == 0 && *a.LogicalMiB != 0) {
		return false
	}
	expected := 8
	if _, ok := fields.Fencing["expired_bootstrap_tokens"]; !ok && format == receiptFormat {
		expected--
	}
	if len(fields.Fencing) != expected {
		return false
	}
	for _, n := range fields.Fencing {
		if n == nil || *n < 0 {
			return false
		}
	}
	return true
}

// maxRetiredExecutionKeys equals machines.MaxRetiredExecutionKeys and the
// configuration bound on execution_retired_public_keys.
const maxRetiredExecutionKeys = 4

var errStartup = errors.New("restored installation verification failed")

// A receipt is retained for the installation's lifetime. Compare the
// source snapshot with its restore time, without expiring an old restore.
func validRecoveryPoint(snapshot, restored time.Time) bool {
	return !snapshot.IsZero() && !restored.IsZero() && !snapshot.After(restored.Add(maxSnapshotSkew))
}

// LoadConfiguredReceipt checks the protected receipt against installation
// settings. Callers must still check database and loaded key identities.
func LoadConfiguredReceipt(cfg config.Config) (Receipt, error) {
	r, err := loadReceipt(cfg.RecoveryReceiptFile, cfg.RecoveryReceiptSHA256)
	if err != nil || r.CheckConfig(cfg) != nil {
		return Receipt{}, errStartup
	}
	return r, nil
}

// LoadReceipt inspects a protected receipt without installation settings.
// Use LoadConfiguredReceipt for startup and upgrade review.
func LoadReceipt(path string) (Receipt, error) {
	return loadReceipt(path, "")
}

func loadReceipt(path, pin string) (Receipt, error) {
	var r Receipt
	// Hash the same bytes we decode, including any terminal newline.
	raw, err := readProtected(path, 1<<20)
	if err != nil || (pin != "" && sha256Hex(raw) != pin) {
		return r, errStartup
	}
	if strictJSON(raw, &r) != nil {
		return Receipt{}, errStartup
	}
	if (r.Format != receiptFormat && r.Format != receiptFormatV2) || !r.Completed || r.FailedStage != "" || (r.Mode != ModeFenced && r.Mode != ModeTakeover) || !schemaPattern.MatchString(r.Schema) || !hex64.MatchString(r.Migrations.PlanSHA256) || r.Migrations.Version < 1 {
		return Receipt{}, errStartup
	}
	if !hex64.MatchString(r.BackupManifestSHA256) || r.SourceOrigin == "" || r.TargetOrigin == "" || !validRecoveryPoint(r.SourceSnapshotAt, r.RestoredAt) {
		return Receipt{}, errStartup
	}
	if r.Fencing == nil || !validReceiptCounts(raw, r.Format) {
		return Receipt{}, errStartup
	}
	if r.Mode == ModeTakeover {
		if !hex64.MatchString(r.AttestationSHA256) || r.Fencing.RevokedNodes != 0 || r.Fencing.RetiredCertificates != 0 {
			return Receipt{}, errStartup
		}
	} else if r.AttestationSHA256 != "" {
		return Receipt{}, errStartup
	}
	if r.Artifacts == nil || len(r.Artifacts.Failures) != 0 || r.Artifacts.References < 0 || r.Artifacts.References > maxArtifactReferences || r.Artifacts.Verified != r.Artifacts.References {
		return Receipt{}, errStartup
	}
	if !r.Keys.spkiWellFormed() || (r.SourceKeys != nil && !r.SourceKeys.spkiWellFormed()) {
		return Receipt{}, errStartup
	}
	if list, err := r.excludedSigners(); err != nil || !r.Keys.acceptsExclusions(list) {
		return Receipt{}, errStartup
	}
	if r.Format == receiptFormat {
		if r.SourceKeys != nil || r.SourceExecutionKey != "" {
			return Receipt{}, errStartup
		}
		return r, nil
	}
	if r.Mode != ModeFenced || r.SourceKeys == nil || r.SourceKeys.empty() || !r.SourceKeys.sameComponents(r.Keys) || r.Keys.sharesKey(*r.SourceKeys) {
		return Receipt{}, errStartup
	}
	if r.SourceExecutionKey != SourceExecutionKeyRetained && r.SourceExecutionKey != SourceExecutionKeyCompromised {
		return Receipt{}, errStartup
	}
	return r, nil
}

// sameComponents reports whether both identities configure the same keys.
func (k KeyIdentity) sameComponents(o KeyIdentity) bool {
	return (k.NodeCACertSHA256 != "") == (o.NodeCACertSHA256 != "") && (k.ExecutionSigningPublicKey != "") == (o.ExecutionSigningPublicKey != "")
}

// sharesKey reports whether any configured key of k is also a key of o: the
// same CA certificate, a CA certificate for the same key (when both record
// the CA key identity), or the same execution key. An identity written
// before node_ca_spki_sha256 existed is compared by certificate hash only, so
// a CA re-signed with its key is not recognised (OPS-05 K6 residual).
func (k KeyIdentity) sharesKey(o KeyIdentity) bool {
	return o.usesCAForExecution(k) || k.usesCAForExecution(o) ||
		(k.NodeCACertSHA256 != "" && (k.NodeCACertSHA256 == o.NodeCACertSHA256 || k.NodeCACertSHA256 == o.VerifyCACertSHA256)) ||
		(k.NodeCASPKISHA256 != "" && k.NodeCASPKISHA256 == o.VerifyCASPKISHA256) ||
		o.recordedRetired(k.ExecutionSigningPublicKey) ||
		(k.NodeCASPKISHA256 != "" && k.NodeCASPKISHA256 == o.NodeCASPKISHA256) ||
		(k.ExecutionSigningPublicKey != "" && k.ExecutionSigningPublicKey == o.ExecutionSigningPublicKey)
}

// spkiWellFormed requires an optional CA key identity to be a SHA-256 and to
// belong to a recorded CA certificate.
func (k KeyIdentity) spkiWellFormed() bool {
	return k.validVerification() && (k.NodeCASPKISHA256 == "" || (hex64.MatchString(k.NodeCASPKISHA256) && k.NodeCACertSHA256 != ""))
}

// loadedCA derives the public identity of a node CA the control plane loaded.
func loadedCA(certPEM []byte) (KeyIdentity, error) {
	cert, err := caCertificate(certPEM)
	if err != nil {
		return KeyIdentity{}, err
	}
	spki, err := caKeyIdentity(cert)
	if err != nil {
		return KeyIdentity{}, err
	}
	return KeyIdentity{NodeCACertSHA256: sha256Hex(cert.Raw), NodeCASPKISHA256: spki}, nil
}

// CheckConfig enforces identity separation: a fenced restore must serve a
// different external origin than the original installation.
func (r Receipt) CheckConfig(cfg config.Config) error {
	if cfg.ExternalOrigin != r.TargetOrigin {
		return errStartup
	}
	if r.Mode == ModeFenced && !distinctRecoveryOrigins(r.SourceOrigin, cfg.ExternalOrigin) {
		return errStartup
	}
	if (r.Keys.NodeCACertSHA256 != "") != (cfg.NodeCACertFile != "") || (r.Keys.ExecutionSigningPublicKey != "") != (cfg.ExecutionSigningKeyFile != "") {
		return errStartup
	}
	return nil
}

// CheckDatabase runs before migrations: the selected schema must be the
// restored one and its applied migrations must begin with the restored plan.
func (r Receipt) CheckDatabase(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errStartup
	}
	return r.checkDatabase(ctx, db)
}

// CheckDatabaseTx checks the same restored prefix in the caller's snapshot.
// The caller retains ownership of the transaction.
func (r Receipt) CheckDatabaseTx(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return errStartup
	}
	return r.checkDatabase(ctx, tx)
}

func (r Receipt) checkDatabase(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) error {
	if ctx == nil || r.Migrations.Version < 1 {
		return errStartup
	}
	var schema sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT pg_catalog.current_schema()`).Scan(&schema); err != nil || !schema.Valid || schema.String != r.Schema {
		return errStartup
	}
	rows, err := readMigrations(ctx, db, r.Schema)
	if err != nil || int64(len(rows)) < r.Migrations.Version {
		return errStartup
	}
	if migrationState(rows[:r.Migrations.Version]).PlanSHA256 != r.Migrations.PlanSHA256 {
		return errStartup
	}
	return nil
}

// CheckKeys compares the keys the control plane actually loaded. After a
// fenced restore (v2 receipt) it also refuses the source installation's keys,
// even if they were named as target keys: the two installations must never
// share an authority key. A receipt that records the source CA's key
// identity also refuses any CA certificate for that key.
func (r Receipt) CheckKeys(nodeCACertPEM []byte, executionSigningPublicKey string) error {
	var loaded KeyIdentity
	if len(nodeCACertPEM) != 0 {
		var err error
		if loaded, err = loadedCA(nodeCACertPEM); err != nil {
			return errStartup
		}
	}
	loaded.ExecutionSigningPublicKey = executionSigningPublicKey
	if loaded.NodeCACertSHA256 != r.Keys.NodeCACertSHA256 || loaded.ExecutionSigningPublicKey != r.Keys.ExecutionSigningPublicKey {
		return errStartup
	}
	// A recorded CA key identity must be the loaded CA's.
	if r.Keys.NodeCASPKISHA256 != "" && loaded.NodeCASPKISHA256 != r.Keys.NodeCASPKISHA256 {
		return errStartup
	}
	if list, err := r.excludedSigners(); err != nil || !loaded.acceptsExclusions(list) {
		return errStartup
	}
	if r.SourceKeys != nil && loaded.sharesKey(*r.SourceKeys) {
		return errStartup
	}
	return nil
}

// ExecutionRetiredKeys returns the verification-only execution keys the
// control plane must load. Takeover preserves recorded verification history.
// A v2 receipt adds the source's execution public key when the restore kept
// it as history, and refuses a configuration that lists it after a restore
// made because of a compromise.
func (r Receipt) ExecutionRetiredKeys(configured []string) ([]string, error) {
	list, err := r.excludedSigners()
	if err != nil {
		return nil, errStartup
	}
	for _, key := range configured {
		if excludesSPKI(list, executionSPKI(key)) {
			return nil, errStartup
		}
	}
	if r.Mode == ModeTakeover && r.Keys.hasVerification() {
		v, err := verificationIdentity(r.Keys, nil, configured)
		if err != nil || v.RetiredExecutionKeys != r.Keys.RetiredExecutionKeys {
			return nil, errStartup
		}
	}
	out := append([]string(nil), configured...)
	if r.SourceKeys == nil || r.SourceKeys.ExecutionSigningPublicKey == "" {
		return out, nil
	}
	source := r.SourceKeys.ExecutionSigningPublicKey
	listed := false
	for _, k := range configured {
		listed = listed || k == source
	}
	switch r.SourceExecutionKey {
	case SourceExecutionKeyCompromised:
		if listed {
			return nil, errStartup
		}
	case SourceExecutionKeyRetained:
		if !listed {
			out = append(out, source)
		}
	default:
		return nil, errStartup
	}
	if len(out) > maxRetiredExecutionKeys {
		return nil, errStartup
	}
	return out, nil
}
