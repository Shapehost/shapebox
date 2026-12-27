package cprecovery

import (
	"context"
	"database/sql"
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// Attestation is the operator's protected statement, required for takeover,
// that the original installation is fenced by trusted evidence (powered off,
// credentials revoked, network isolated) and accepted no writes after the
// backup snapshot. Without it only a fenced restore is possible.
type Attestation struct {
	Version              int       `json:"version"`
	BackupManifestSHA256 string    `json:"backup_manifest_sha256"`
	OriginalOrigin       string    `json:"original_external_origin"`
	OriginalFencedBy     string    `json:"original_fenced_by"`
	OriginalFencedAt     time.Time `json:"original_fenced_at"`
	NoWritesAfterBackup  bool      `json:"no_writes_after_backup"`
}

// RestoreOptions selects a verified backup and a fresh target installation
// described by its own control-plane configuration. Takeover also needs the
// separately wrapped source keys. A fenced restore generates fresh authority
// keys and refuses a key bundle, so the source's private keys never reach a
// fenced target. SourceExecutionKey is required for a fenced restore and has
// no default (OPS-05 K5 Q5a): retained or compromised. Takeover refuses it.
type RestoreOptions struct {
	Backup               string
	BackupManifestSHA256 string // Optional independently retained digest of the selected manifest.
	KeyBundle            string
	WrappingKey          string
	TargetConfigPath     string
	PostgresBin          string
	Mode                 string
	AttestationPath      string
	SourceExecutionKey   string
	Backends             map[BackendKey]snapshotpublication.Backend
	// ArtifactVerify bounds artifact verification; the zero value means
	// --artifact-concurrency DefaultArtifactVerifyConcurrency.
	ArtifactVerify ArtifactVerifyOptions
	Timeout        time.Duration
}

// VerifiedBackup is a backup whose files match its sealed manifest.
type VerifiedBackup struct {
	Dir            string
	Manifest       BackupManifest
	ManifestSHA256 string
	Inventory      Inventory
	Artifacts      ArtifactSet
}

// VerifyBackup checks directory protection, every sealed file digest and the
// migration identity against this release. It reads no database.
func VerifyBackup(dir string) (VerifiedBackup, error) {
	return VerifyBackupPinned(dir, "")
}

// VerifyBackupPinned performs the same checks as VerifyBackup. A nonempty
// wantManifest must be the independently retained lowercase SHA-256 of the
// exact manifest bytes. Check it before trusting any fields or reading payloads.
func VerifyBackupPinned(dir, wantManifest string) (VerifiedBackup, error) {
	v := VerifiedBackup{Dir: dir}
	if wantManifest != "" && !hex64.MatchString(wantManifest) {
		return v, refuse("verify_backup", "invalid backup manifest SHA-256")
	}
	if err := guardProtectedDir(dir); err != nil {
		return v, refuse("verify_backup", err.Error())
	}
	raw, err := readProtected(filepath.Join(dir, manifestFile), 1<<20)
	if err != nil {
		return v, refuse("verify_backup", "manifest missing or unprotected; backup is incomplete")
	}
	digest := sha256Hex(raw)
	if wantManifest != "" && digest != wantManifest {
		return v, refuse("verify_backup", "manifest changed from the expected digest")
	}
	// The CA key identity is checked as LoadReceipt checks it, so a fenced
	// restore cannot complete into a receipt the control plane refuses.
	if err = strictJSON(raw, &v.Manifest); err != nil || v.Manifest.Format != backupFormat || !schemaPattern.MatchString(v.Manifest.Source.Schema) || !v.Manifest.Keys.spkiWellFormed() {
		return v, refuse("verify_backup", "manifest is malformed")
	}
	// A restore must not write a receipt with an unknown recovery point
	// or source origin. Allow the same database clock skew as retention.
	if v.Manifest.Source.ExternalOrigin == "" || !validRecoveryPoint(v.Manifest.SnapshotAt, time.Now()) {
		return v, refuse("verify_backup", "backup source origin or snapshot time is invalid")
	}
	v.ManifestSHA256 = digest
	if len(v.Manifest.Files) != 3 {
		return v, refuse("verify_backup", "manifest file set is malformed")
	}
	for _, name := range []string{dumpFile, inventoryFile, artifactsFile} {
		want, ok := v.Manifest.Files[name]
		if !ok {
			return v, refuse("verify_backup", "manifest file set is malformed")
		}
		sum, n, err := hashProtected(filepath.Join(dir, name))
		if err != nil || sum != want.SHA256 || n != want.Bytes {
			return v, refuse("verify_backup", name+" is missing or does not match the manifest")
		}
	}
	if err = exactMigrations(v.Manifest.Migrations.Rows); err != nil || !sameMigrations(migrationState(v.Manifest.Migrations.Rows), v.Manifest.Migrations) {
		return v, refuse("verify_backup", "backup migrations do not match this release")
	}
	raw, err = readProtected(filepath.Join(dir, inventoryFile), maxDocumentBytes)
	var tooLarge *DocumentTooLargeError
	if errors.As(err, &tooLarge) {
		return v, refuseErr("verify_backup", err)
	}
	if err != nil || strictJSON(raw, &v.Inventory) != nil {
		return v, refuse("verify_backup", inventoryFile+" is malformed")
	}
	summary, ok := v.Inventory.summary()
	if !ok || summary != v.Manifest.Inventory {
		return v, refuse("verify_backup", "inventory summary does not match inventory")
	}
	if v.Artifacts, err = readArtifacts(filepath.Join(dir, artifactsFile)); err != nil {
		return v, refuseErr("verify_backup", err)
	}
	if len(v.Artifacts.References) != v.Manifest.Artifacts.References || !maps.Equal(v.Artifacts.Excluded, v.Manifest.Artifacts.Excluded) {
		return v, refuse("verify_backup", "artifact manifest is malformed")
	}
	return v, nil
}

// keyOptions checks the key inputs for the mode before anything else is read.
// A fenced restore never opens a key bundle: its target gets fresh keys.
func (o RestoreOptions) keyOptions() (string, error) {
	switch o.Mode {
	case ModeFenced:
		if o.KeyBundle != "" || o.WrappingKey != "" {
			return "", errors.New("fenced restore generates fresh authority keys and never opens the source key bundle; omit --keys and --wrapping-key (check the bundle in custody with verify-key-bundle)")
		}
		// No default (OPS-05 K5 Q5a): a restore after a compromise that forgot
		// the choice would otherwise keep the old key as verify-only.
		switch o.SourceExecutionKey {
		case SourceExecutionKeyRetained:
			return SourceExecutionKeyRetained, nil
		case SourceExecutionKeyCompromised:
			return SourceExecutionKeyCompromised, nil
		case "":
			return "", errors.New(SourceExecutionKeyChoices)
		}
		return "", errors.New("unknown --source-execution-key value; " + SourceExecutionKeyChoices)
	case ModeTakeover:
		if o.SourceExecutionKey != "" {
			return "", errors.New("source execution key disposition applies only to fenced restore; takeover keeps the source keys")
		}
		if o.KeyBundle == "" || o.WrappingKey == "" {
			return "", errors.New("takeover requires the wrapped key bundle and its wrapping key")
		}
		return "", nil
	}
	return "", errors.New("mode must be fenced, or takeover with an attestation")
}

// SourceExecutionKeyChoices is the refusal a fenced restore gives without a
// valid source execution key disposition. It lists both choices.
const SourceExecutionKeyChoices = "fenced restore requires --source-execution-key: retained (the source execution key is not known to be compromised; its public key stays a verification-only retired key) or compromised (it is never listed)"

// CheckKeyInputs applies the key-input rules Restore checks first, so a
// caller can refuse before it opens anything else.
func (o RestoreOptions) CheckKeyInputs() error {
	_, err := o.keyOptions()
	return err
}

// Recovery documents must give a single answer for
// each field. Reject duplicate names at every depth and require exact JSON
// tags so a case variant cannot override a refusal.
func strictJSON(raw []byte, out any) error {
	return jsonv2.Unmarshal(raw, out, jsonv2.RejectUnknownMembers(true))
}

func (o RestoreOptions) attestation(v VerifiedBackup) (string, error) {
	if o.Mode == ModeFenced {
		if o.AttestationPath != "" {
			return "", errors.New("attestation is only accepted for takeover")
		}
		return "", nil
	}
	if o.Mode != ModeTakeover || o.AttestationPath == "" {
		return "", errors.New("mode must be fenced, or takeover with an attestation")
	}
	raw, err := readProtected(o.AttestationPath, 64<<10)
	if err != nil {
		return "", errors.New("attestation must be a protected private file")
	}
	var a Attestation
	if strictJSON(raw, &a) != nil || a.Version != 1 {
		return "", errors.New("attestation is malformed")
	}
	switch {
	case a.BackupManifestSHA256 != v.ManifestSHA256:
		return "", errors.New("attestation names a different backup")
	case a.OriginalOrigin != v.Manifest.Source.ExternalOrigin:
		return "", errors.New("attestation names a different original installation")
	case len(strings.TrimSpace(a.OriginalFencedBy)) < 8 || len(a.OriginalFencedBy) > 512:
		return "", errors.New("attestation must describe the fencing evidence")
	case a.OriginalFencedAt.IsZero() || a.OriginalFencedAt.After(time.Now().Add(5*time.Minute)):
		return "", errors.New("attestation fencing time is invalid")
	case !a.NoWritesAfterBackup:
		return "", errors.New("original may have accepted writes after the backup; use fenced restore and node re-enrollment")
	}
	return sha256Hex(raw), nil
}

func absent(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

func (o RestoreOptions) targetConfig(v VerifiedBackup) (config.Config, error) {
	cfg, err := config.Load(o.TargetConfigPath)
	if err != nil {
		return cfg, errors.New("target configuration is invalid")
	}
	if cfg.RecoveryReceiptSHA256 != "" {
		return cfg, errors.New("set recovery_receipt_sha256 only after a successful restore")
	}
	if cfg.RecoveryReceiptFile == "" {
		return cfg, errors.New("target configuration must set recovery_receipt_file")
	}
	if err = guardOutputParent(cfg.RecoveryReceiptFile); err != nil || !absent(cfg.RecoveryReceiptFile) {
		return cfg, errors.New("receipt path must be new under a protected directory")
	}
	if o.Mode == ModeFenced && !distinctRecoveryOrigins(v.Manifest.Source.ExternalOrigin, cfg.ExternalOrigin) {
		return cfg, errors.New("fenced restore must use a different external origin than the original")
	}
	k := v.Manifest.Keys
	if (k.NodeCACertSHA256 != "") != (cfg.NodeCACertFile != "") || (k.ExecutionSigningPublicKey != "") != (cfg.ExecutionSigningKeyFile != "") {
		return cfg, errors.New("target key configuration does not match the backed-up authority keys")
	}
	for _, p := range []string{cfg.NodeCACertFile, cfg.NodeCAKeyFile, cfg.ExecutionSigningKeyFile} {
		if p == "" {
			continue
		}
		if err = guardOutputParent(p); err != nil || !absent(p) {
			return cfg, errors.New("target key paths must be new files under protected directories")
		}
	}
	if err := checkTargetVerification(o.Mode, cfg, k); err != nil {
		return cfg, err
	}
	if o.Mode == ModeFenced {
		disposition, err := o.keyOptions()
		if err != nil {
			return cfg, err
		}
		// The same rule the control plane applies at startup, checked now so a
		// restore cannot complete into an installation that refuses to start.
		src := k
		candidate := Receipt{SourceKeys: &src, SourceExecutionKey: disposition}
		if _, err = candidate.excludedSigners(); err != nil {
			return cfg, errors.New("cannot preserve the complete signer exclusion history")
		}
		if _, err = candidate.ExecutionRetiredKeys(cfg.ExecutionRetiredPublicKeys); err != nil {
			if disposition == SourceExecutionKeyCompromised {
				return cfg, errors.New("target configuration lists the compromised source execution key as a retired key")
			}
			return cfg, errors.New("target configuration has no room for the source execution key among at most four retired keys")
		}
	}
	return cfg, nil
}

// freshAuthority generates new authority keys for a fenced target, one for
// each key the source had, and requires each to differ from the source's.
// The source's private keys are never read.
func freshAuthority(source KeyIdentity) (keyMaterial, KeyIdentity, error) {
	var m keyMaterial
	if source.NodeCACertSHA256 != "" {
		cert, key, err := nodepki.CreateCA(time.Now())
		if err != nil {
			return keyMaterial{}, KeyIdentity{}, errors.New("fresh node CA generation failed")
		}
		m.NodeCACertPEM, m.NodeCAKeyPEM = string(cert), string(key)
		clear(key)
	}
	if source.ExecutionSigningPublicKey != "" {
		key, err := executiongrant.GenerateKey()
		if err != nil {
			return keyMaterial{}, KeyIdentity{}, errors.New("fresh execution key generation failed")
		}
		m.ExecutionSigningKeyPEM = string(key)
		clear(key)
	}
	id, err := m.identity()
	if err != nil {
		return keyMaterial{}, KeyIdentity{}, err
	}
	if !id.sameComponents(source) || id.sharesKey(source) || !id.acceptsExclusions(source.ExcludedSignerSPKIs) {
		return keyMaterial{}, KeyIdentity{}, errors.New("fresh authority keys do not replace every source key")
	}
	return m, id, nil
}

// targetPreflight requires a separate, fresh target: matching encoding and
// collation, an absent (or, for public, empty) schema and a search path that
// will select the restored schema.
func targetPreflight(ctx context.Context, db *sql.DB, v VerifiedBackup) error {
	var enc, coll, ctype, user, path string
	if err := db.QueryRowContext(ctx, `SELECT pg_encoding_to_char(encoding),datcollate,datctype,current_user,current_setting('search_path') FROM pg_database WHERE datname=current_database()`).Scan(&enc, &coll, &ctype, &user, &path); err != nil {
		return errors.New("target database unavailable")
	}
	if (DatabaseDescription{enc, coll, ctype}) != v.Inventory.Database {
		return errors.New("target database encoding or collation differs from the backup")
	}
	schema := v.Manifest.Source.Schema
	var exists bool
	var objects int
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1),(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1)+(SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1)+(SELECT count(*) FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname=$1)`, schema).Scan(&exists, &objects); err != nil {
		return errors.New("target database unavailable")
	}
	if (schema != "public" && exists) || objects != 0 {
		return errors.New("target schema already exists or is not empty; restore requires a fresh installation")
	}
	for _, entry := range strings.Split(path, ",") {
		name := strings.Trim(strings.TrimSpace(entry), `"`)
		if name == "$user" {
			name = user
		}
		if name == schema {
			return nil
		}
		var shadow bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, name).Scan(&shadow); err != nil {
			return errors.New("target database unavailable")
		}
		if shadow {
			return errors.New("target search_path selects a different existing schema first")
		}
	}
	return errors.New("target database URL search_path does not select the restored schema")
}

// fence revokes every credential a copied database would otherwise honour.
// Fenced mode also revokes all node identities: the original's nodes can no
// longer authenticate to, or receive commands from, the restored installation.
func fence(ctx context.Context, tx *sql.Tx, schema string, revokeNodes bool) (FencingResult, error) {
	var r FencingResult
	q := func(t string) string { return pgx.Identifier{schema, t}.Sanitize() }
	statements := []struct {
		sql string
		dst *int64
	}{
		{`UPDATE ` + q("auth_sessions") + ` SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL`, &r.RevokedSessions},
		{`UPDATE ` + q("preview_browser_sessions") + ` SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL`, &r.RevokedPreviewSession},
		{`DELETE FROM ` + q("auth_oidc_flows"), &r.DiscardedOIDCFlows},
		{`UPDATE ` + q("auth_bootstrap") + ` SET expires_at=clock_timestamp() WHERE consumed_at IS NULL AND expires_at>clock_timestamp()`, &r.ExpiredBootstrap},
		{`UPDATE ` + q("enrollment_tickets") + ` SET expires_at=clock_timestamp() WHERE consumed_at IS NULL AND expires_at>clock_timestamp()`, &r.ExpiredEnrollment},
		{`UPDATE ` + q("node_certificate_recoveries") + ` SET expires_at=clock_timestamp() WHERE consumed_at IS NULL AND expires_at>clock_timestamp()`, &r.ExpiredCertRecovery},
	}
	if revokeNodes {
		statements = append(statements,
			struct {
				sql string
				dst *int64
			}{`UPDATE ` + q("nodes") + ` SET state='Revoked',revoked_at=coalesce(revoked_at,clock_timestamp()) WHERE state<>'Revoked'`, &r.RevokedNodes},
			struct {
				sql string
				dst *int64
			}{`UPDATE ` + q("node_certificates") + ` SET status='retired',overlap_until=NULL WHERE status<>'retired'`, &r.RetiredCertificates})
	}
	for _, s := range statements {
		res, err := tx.ExecContext(ctx, s.sql)
		if err != nil {
			return r, errors.New("fencing statement failed")
		}
		if *s.dst, err = res.RowsAffected(); err != nil {
			return r, err
		}
	}
	return r, nil
}

// Restore performs the verified, fenced restore. All refusals before the
// pg_restore stage leave the target untouched. On subsequent errors it
// attempts full node fencing and an incomplete receipt. Keep the target
// offline after any failure, including uncertain receipt publication.
func Restore(ctx context.Context, o RestoreOptions) (Receipt, error) {
	started := time.Now()
	clock := &stageClock{}
	r := Receipt{Format: receiptFormat, Mode: o.Mode}
	if o.Mode == ModeFenced {
		r.Format = receiptFormatV2
	}
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Hour
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	// The key inputs are checked before anything is read: a fenced restore
	// given a key bundle or wrapping key refuses before it opens the backup,
	// and it never opens either file (OPS-05 K1).
	disposition, err := o.keyOptions()
	if err != nil {
		return r, refuse("keys", err.Error())
	}

	clock.begin("verify_backup")
	v, err := VerifyBackupPinned(o.Backup, o.BackupManifestSHA256)
	if err != nil {
		return r, err
	}
	r.BackupManifestSHA256, r.SourceSnapshotAt, r.SourceOrigin, r.Schema = v.ManifestSHA256, v.Manifest.SnapshotAt, v.Manifest.Source.ExternalOrigin, v.Manifest.Source.Schema
	r.Migrations = MigrationSummary{v.Manifest.Migrations.Version, v.Manifest.Migrations.PlanSHA256}
	if o.Mode == ModeTakeover {
		// A fenced receipt names its fresh keys only once they exist (keys
		// stage); it never names the source's as its own.
		r.Keys = v.Manifest.Keys
	}
	// Backups taken before OPS-15 could record no authority keys. No key
	// bundle can match an empty identity (export-keys refuses one), so say so
	// before reading any attestation or target configuration.
	if v.Manifest.Keys.empty() {
		return r, refuse("keys", "backup records no authority keys; it cannot be restored")
	}

	clock.begin("target_configuration")
	if r.AttestationSHA256, err = o.attestation(v); err != nil {
		return r, refuse("identity", err.Error())
	}
	cfg, err := o.targetConfig(v)
	if err != nil {
		return r, refuse("target_configuration", err.Error())
	}
	r.TargetOrigin = cfg.ExternalOrigin
	t, err := locateTools(o.PostgresBin)
	if err != nil {
		return r, refuse("target_configuration", err.Error())
	}
	restoreVersion, err := restoreTool(ctx, "target_configuration", t, v)
	if err != nil {
		return r, err
	}

	clock.begin("keys")
	var material keyMaterial
	if o.Mode == ModeFenced {
		// OPS-05 K1: the target gets its own authority. The source's public
		// identity is kept only as history the target must never load.
		source := v.Manifest.Keys
		if material, r.Keys, err = freshAuthority(source); err != nil {
			return r, refuse("keys", err.Error())
		}
		r.SourceKeys, r.SourceExecutionKey = &source, disposition
	} else if material, _, err = openKeyBundle(o.KeyBundle, o.WrappingKey, v.Manifest.Keys); err != nil {
		return r, refuse("keys", err.Error())
	}

	clock.begin("artifacts")
	verifyOptions := o.ArtifactVerify
	if verifyOptions == (ArtifactVerifyOptions{}) {
		verifyOptions, _ = ArtifactVerifyConcurrency(DefaultArtifactVerifyConcurrency)
	}
	verification, err := VerifyArtifactsWith(ctx, v.Artifacts, o.Backends, verifyOptions)
	if err != nil {
		return r, refuse("artifacts", err.Error())
	}
	r.Artifacts = &verification
	if len(verification.Failures) != 0 || verification.Verified != verification.References {
		return r, refuse("artifacts", "referenced artifacts are missing or do not match their pinned digests")
	}

	clock.begin("target_preflight")
	// With the SEC-07 role split the restore runs as the owner (migration)
	// role: pg_restore --no-owner makes the restoring role the owner of
	// every object, and the runtime role must own nothing. Its grants are
	// written by the next `shapebox db migrate`.
	urlFile := cfg.DatabaseURLFile
	if cfg.RoleSplit() {
		urlFile = cfg.MigrationDatabaseURLFile
	}
	secret, err := config.ReadSecret(urlFile)
	if err != nil {
		return r, refuse("target_preflight", "target database URL must be a protected private file")
	}
	db, conn, err := openDatabase(string(secret))
	clear(secret)
	if err != nil {
		return r, refuse("target_preflight", err.Error())
	}
	defer db.Close()
	server, err := serverVersion(ctx, db)
	if err != nil {
		return r, refuse("target_preflight", err.Error())
	}
	if err = checkRestoreServer("target_preflight", restoreVersion, server); err != nil {
		return r, err
	}
	if err = targetPreflight(ctx, db, v); err != nil {
		return r, refuse("target_preflight", err.Error())
	}
	if err = restorePrivileges(ctx, db, "target_preflight", v.Manifest.Source.Schema); err != nil {
		return r, err
	}
	list, removeList, err := restoreList(ctx, t, v)
	if err != nil {
		return r, refuse("target_preflight", err.Error())
	}
	defer removeList()

	// From here the target holds restored data: every failure must fence.
	failed := func(stage, reason string) (Receipt, error) {
		clock.end()
		r.Completed, r.FailedStage, r.Stages = false, stage, clock.stages
		// A prior takeover fence preserved nodes. Only report full failure
		// fencing if the cleanup transaction itself commits.
		r.Fencing = nil
		r.TotalMillis = time.Since(started).Milliseconds()
		cleanup, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		if tx, e := db.BeginTx(cleanup, nil); e == nil {
			if f, e := fence(cleanup, tx, v.Manifest.Source.Schema, true); e == nil && tx.Commit() == nil {
				r.Fencing = &f
			} else {
				tx.Rollback()
			}
		}
		r.RestoredAt = time.Now().UTC()
		if e := createPrivateJSON(cfg.RecoveryReceiptFile, r); e != nil {
			reason += "; refusal receipt could not be written"
		}
		return r, refuse(stage, reason)
	}

	clock.begin("pg_restore")
	if _, _, err = runTool(ctx, t.restore, pgRestoreArgs(conn.database, filepath.Join(v.Dir, dumpFile), list), conn.environment(), o.Timeout); err != nil {
		return failed("pg_restore", "pg_restore failed")
	}

	clock.begin("verify_and_fence")
	c, err := db.Conn(ctx)
	if err != nil {
		return failed("verify_and_fence", "target database unavailable")
	}
	defer c.Close()
	tx, err := c.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return failed("verify_and_fence", "target database unavailable")
	}
	defer tx.Rollback()
	var current sql.NullString
	if err = tx.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&current); err != nil || current.String != v.Manifest.Source.Schema {
		tx.Rollback()
		return failed("verify_and_fence", "target database URL does not select the restored schema")
	}
	rows, err := readMigrations(ctx, tx, v.Manifest.Source.Schema)
	if err != nil || exactMigrations(rows) != nil || !sameMigrations(migrationState(rows), v.Manifest.Migrations) {
		tx.Rollback()
		return failed("verify_and_fence", "restored migrations or checksums differ from the backup")
	}
	inv, err := collectInventory(ctx, tx, v.Manifest.Source.Schema)
	if err != nil {
		tx.Rollback()
		return failed("verify_and_fence", "restored inventory unavailable")
	}
	if err = compareInventory(v.Inventory, inv); err != nil {
		tx.Rollback()
		return failed("verify_and_fence", "restored metadata differs from the backup: "+err.Error())
	}
	if err = checkRestoredArtifacts(ctx, tx, v); err != nil {
		tx.Rollback()
		return failed("verify_and_fence", err.Error())
	}
	f, err := fence(ctx, tx, v.Manifest.Source.Schema, o.Mode == ModeFenced)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		tx.Rollback()
		return failed("verify_and_fence", "fencing failed")
	}
	r.Fencing = &f

	clock.begin("install_keys")
	for _, k := range []struct{ path, value string }{{cfg.NodeCACertFile, material.NodeCACertPEM}, {cfg.NodeCAKeyFile, material.NodeCAKeyPEM}, {cfg.ExecutionSigningKeyFile, material.ExecutionSigningKeyPEM}} {
		if k.path == "" {
			continue
		}
		if err = createPrivateFile(k.path, []byte(k.value)); err != nil {
			return failed("install_keys", "key installation failed; remove partially installed key files before retrying")
		}
	}
	material = keyMaterial{}

	clock.end()
	r.Completed, r.Stages = true, clock.stages
	r.RestoredAt = time.Now().UTC()
	r.TotalMillis = time.Since(started).Milliseconds()
	r.CleanupSyncUnconfirmed, err = publishReceipt(cfg.RecoveryReceiptFile, r, createPrivateJSON, syncDir, os.Remove)
	if err != nil {
		// The takeover transaction retained the source node identities.
		// Losing the final receipt still requires the full failure fence.
		return failed("receipt", "completion receipt publication failed")
	}
	return r, nil
}

// pgRestoreArgs is the one pg_restore invocation, shared by Restore and the
// restore check so the check proves what a real restore would do. list is
// the --use-list of a public-schema backup (restoreList) and empty otherwise,
// which leaves the invocation exactly as it was before OPS-38.
func pgRestoreArgs(database, dump, list string) []string {
	args := []string{"--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges", "--no-password", "--dbname=" + database}
	if list != "" {
		args = append(args, "--use-list="+list)
	}
	return append(args, dump)
}
