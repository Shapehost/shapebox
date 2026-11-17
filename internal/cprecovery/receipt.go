package cprecovery

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ccycv/agents-cloud/internal/config"
)

const receiptFormat = "agents-cloud-control-plane-restore-receipt-v1"

// Fencing modes. Fenced is the default: the restored installation keeps the
// metadata and keys but cannot command, or be reached by, any node enrolled in
// the original. Takeover keeps node identities for an original that has been
// fenced by trusted out-of-band evidence and wrote nothing after the backup.
const (
	ModeFenced   = "fenced"
	ModeTakeover = "takeover"
)

// Receipt is written last by a restore to the target configuration's
// recovery_receipt_file. The control plane refuses to start a restored
// installation unless the receipt is complete and matches its database,
// configuration and loaded keys.
type Receipt struct {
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

var errStartup = errors.New("restored installation verification failed")

// LoadReceipt reads a protected receipt for control-plane startup.
func LoadReceipt(path string) (Receipt, error) {
	var r Receipt
	raw, err := readProtected(path, 1<<20)
	if err != nil {
		return r, errStartup
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || r.Format != receiptFormat || !r.Completed || r.FailedStage != "" || (r.Mode != ModeFenced && r.Mode != ModeTakeover) || !schemaPattern.MatchString(r.Schema) || !hex64.MatchString(r.Migrations.PlanSHA256) || r.Migrations.Version < 1 {
		return Receipt{}, errStartup
	}
	if r.Mode == ModeTakeover && !hex64.MatchString(r.AttestationSHA256) {
		return Receipt{}, errStartup
	}
	if r.Fencing == nil || r.Artifacts == nil || len(r.Artifacts.Failures) != 0 || r.Artifacts.Verified != r.Artifacts.References {
		return Receipt{}, errStartup
	}
	return r, nil
}

// CheckConfig enforces identity separation: a fenced restore must serve a
// different external origin than the original installation.
func (r Receipt) CheckConfig(cfg config.Config) error {
	if cfg.ExternalOrigin != r.TargetOrigin {
		return errStartup
	}
	if r.Mode == ModeFenced && cfg.ExternalOrigin == r.SourceOrigin {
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
	var schema sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil || !schema.Valid || schema.String != r.Schema {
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

// CheckKeys compares the keys the control plane actually loaded.
func (r Receipt) CheckKeys(nodeCACertPEM []byte, executionSigningPublicKey string) error {
	if r.Keys.NodeCACertSHA256 != "" {
		cert, err := caCertificate(nodeCACertPEM)
		if err != nil || sha256Hex(cert.Raw) != r.Keys.NodeCACertSHA256 {
			return errStartup
		}
	} else if len(nodeCACertPEM) != 0 {
		return errStartup
	}
	if executionSigningPublicKey != r.Keys.ExecutionSigningPublicKey {
		return errStartup
	}
	return nil
}
