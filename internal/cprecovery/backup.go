package cprecovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/migrations"
)

const backupFormat = "agents-cloud-control-plane-backup-v1"

const (
	dumpFile      = "metadata.dump"
	inventoryFile = "inventory.json"
	artifactsFile = "artifacts.json"
	manifestFile  = "manifest.json"
)

// BackupManifest is the sanitized, integrity-binding description of one
// backup attempt. It contains no credentials, private keys or row payload.
type BackupManifest struct {
	Format     string                `json:"format"`
	CreatedAt  time.Time             `json:"created_at"`
	SnapshotAt time.Time             `json:"snapshot_at"`
	Source     SourceIdentity        `json:"source"`
	Migrations MigrationState        `json:"migrations"`
	Keys       KeyIdentity           `json:"keys"`
	PgDump     string                `json:"pg_dump_version"`
	Files      map[string]FileDigest `json:"files"`
	Artifacts  ArtifactSummary       `json:"artifacts"`
	Inventory  InventorySummary      `json:"inventory"`
	Stages     []Stage               `json:"stages"`
}
type SourceIdentity struct {
	Schema         string `json:"schema"`
	Database       string `json:"database"`
	ServerVersion  string `json:"server_version"`
	ExternalOrigin string `json:"external_origin"`
}
type MigrationState struct {
	Version    int64                 `json:"version"`
	PlanSHA256 string                `json:"plan_sha256"`
	Rows       []migrations.Identity `json:"rows"`
}
type FileDigest struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}
type ArtifactSummary struct {
	References int            `json:"references"`
	Excluded   map[string]int `json:"excluded_by_state"`
}
type InventorySummary struct {
	Tables    int   `json:"tables"`
	Rows      int64 `json:"rows"`
	Sequences int   `json:"sequences"`
}

func (inv Inventory) summary() (InventorySummary, bool) {
	s := InventorySummary{Tables: len(inv.Tables), Sequences: len(inv.Sequences)}
	for _, t := range inv.Tables {
		if t.Rows < 0 || t.Rows > math.MaxInt64-s.Rows {
			return InventorySummary{}, false
		}
		s.Rows += t.Rows
	}
	return s, true
}

type Stage struct {
	Name   string `json:"name"`
	Millis int64  `json:"duration_ms"`
}

type stageClock struct {
	stages []Stage
	at     time.Time
	name   string
}

func (c *stageClock) begin(name string) {
	c.end()
	c.name, c.at = name, time.Now()
}
func (c *stageClock) end() {
	if c.name != "" {
		c.stages = append(c.stages, Stage{c.name, time.Since(c.at).Milliseconds()})
		c.name = ""
	}
}

// BackupOptions selects an installed control-plane configuration and a new
// protected output directory. Timeout bounds the whole attempt.
type BackupOptions struct {
	Config      config.Config
	Output      string
	PostgresBin string
	Timeout     time.Duration
}

var schemaPattern = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func migrationState(rows []migrations.Identity) MigrationState {
	raw, _ := json.Marshal(rows)
	return MigrationState{Version: int64(len(rows)), PlanSHA256: sha256Hex(raw), Rows: rows}
}

func readMigrations(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, schema string) ([]migrations.Identity, error) {
	rows, err := q.QueryContext(ctx, `SELECT version,name,sha256 FROM `+pgx.Identifier{schema, "schema_migrations"}.Sanitize()+` ORDER BY version`)
	if err != nil {
		return nil, errors.New("schema_migrations unavailable")
	}
	defer rows.Close()
	var out []migrations.Identity
	for rows.Next() {
		var m migrations.Identity
		if err = rows.Scan(&m.Version, &m.Name, &m.SHA256); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func sameMigrations(a, b MigrationState) bool {
	return a.Version == b.Version && a.PlanSHA256 == b.PlanSHA256 && len(a.Rows) == len(b.Rows)
}

// exactMigrations requires the schema to be at exactly this release's
// embedded, checksum-verified migration plan.
func exactMigrations(rows []migrations.Identity) error {
	want := migrations.Embedded()
	if len(rows) != len(want) {
		return errors.New("schema migration version differs from this release; use the matching release")
	}
	for i := range want {
		if rows[i] != want[i] {
			return errors.New("schema migration identity or checksum drift")
		}
	}
	return nil
}

func openDatabase(dsn string) (*sql.DB, connection, error) {
	cfg, c, err := recoveryConfig(dsn)
	if err != nil {
		return nil, c, err
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(2)
	return db, c, nil
}

// Backup takes one consistent backup: an exported REPEATABLE READ snapshot is
// held while migrations, artifact references and the payload-free inventory
// are read and pg_dump dumps the same snapshot. manifest.json is written last;
// its absence marks an incomplete attempt. The directory is never reused.
func Backup(ctx context.Context, o BackupOptions) (BackupManifest, error) {
	var m BackupManifest
	clock := &stageClock{}
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	clock.begin("preflight")
	if err := guardOutputParent(o.Output); err != nil {
		return m, refuse("preflight", err.Error())
	}
	if free, err := freeBytes(filepath.Dir(o.Output)); err != nil || free < 1<<30 {
		return m, refuse("preflight", "output parent needs at least 1 GiB free")
	}
	receipt, err := pinBackupReceipt(&o.Config)
	if err != nil {
		return m, refuse("preflight", err.Error())
	}
	_, keys, err := loadInstallationAuthority(o.Config)
	if err != nil {
		return m, refuse("preflight", err.Error())
	}
	if keys.empty() {
		return m, refuse("preflight", "installation configures no authority keys; a backup without them cannot be restored")
	}
	t, err := locateTools(o.PostgresBin)
	if err != nil {
		return m, refuse("preflight", err.Error())
	}
	pgDump, dumpVersion, err := toolMajor(ctx, t.dump)
	if err != nil {
		return m, refuse("preflight", err.Error())
	}
	secret, err := config.ReadSecret(o.Config.DatabaseURLFile)
	if err != nil {
		return m, refuse("preflight", "database URL must be a protected private file")
	}
	db, conn, err := openDatabase(string(secret))
	clear(secret)
	if err != nil {
		return m, refuse("preflight", err.Error())
	}
	defer db.Close()
	server, err := serverVersion(ctx, db)
	if err != nil {
		return m, refuse("preflight", err.Error())
	}
	if err = checkDump("preflight", dumpVersion, server); err != nil {
		return m, err
	}
	if err = createPrivateDir(o.Output); err != nil {
		return m, refuse("preflight", err.Error())
	}
	m = BackupManifest{Format: backupFormat, CreatedAt: time.Now().UTC(), Keys: keys, PgDump: pgDump, Files: map[string]FileDigest{}}
	m.Source.ExternalOrigin = o.Config.ExternalOrigin

	clock.begin("snapshot")
	c, err := db.Conn(ctx)
	if err != nil {
		return m, refuse("snapshot", "database unavailable")
	}
	defer c.Close()
	tx, err := c.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return m, refuse("snapshot", "database unavailable")
	}
	defer tx.Rollback()
	var snapshot string
	var schema sql.NullString
	if err = tx.QueryRowContext(ctx, `SELECT pg_export_snapshot(),now(),current_schema(),current_database(),current_setting('server_version')`).Scan(&snapshot, &m.SnapshotAt, &schema, &m.Source.Database, &m.Source.ServerVersion); err != nil {
		return m, refuse("snapshot", "snapshot export failed")
	}
	m.SnapshotAt = m.SnapshotAt.UTC()
	if !schema.Valid || !schemaPattern.MatchString(schema.String) || strings.HasPrefix(schema.String, "pg_") {
		return m, refuse("snapshot", "database URL must select one durable lowercase application schema")
	}
	m.Source.Schema = schema.String
	if receipt != nil && receipt.CheckDatabaseTx(ctx, tx) != nil {
		return m, refuse("snapshot", "database does not match the recovery receipt")
	}

	clock.begin("migrations")
	rows, err := readMigrations(ctx, tx, schema.String)
	if err == nil {
		err = exactMigrations(rows)
	}
	if err != nil {
		return m, refuse("migrations", err.Error())
	}
	m.Migrations = migrationState(rows)

	clock.begin("artifact_manifest")
	artifacts, err := collectArtifacts(ctx, tx, schema.String)
	if err != nil {
		return m, refuse("artifact_manifest", err.Error())
	}
	m.Artifacts = ArtifactSummary{References: len(artifacts.References), Excluded: artifacts.Excluded}
	// Refuse before the dump a manifest that verify-backup and restore would
	// refuse for its size (OPS-40).
	artifactsRaw, err := encodeArtifacts(artifacts)
	if err != nil {
		return m, refuseErr("artifact_manifest", err)
	}

	clock.begin("inventory")
	inv, err := collectInventory(ctx, tx, schema.String)
	if err != nil {
		return m, refuse("inventory", err.Error())
	}
	summary, ok := inv.summary()
	if !ok {
		return m, refuse("inventory", "invalid inventory row count")
	}
	m.Inventory = summary

	clock.begin("dump")
	dump := filepath.Join(o.Output, dumpFile)
	pattern := `"` + strings.ReplaceAll(schema.String, `"`, `""`) + `"`
	if _, _, err = runTool(ctx, t.dump, []string{"--format=custom", "--no-password", "--schema=" + pattern, "--snapshot=" + snapshot, "--file=" + dump}, conn.environment(), o.Timeout); err != nil {
		return m, refuse("dump", "pg_dump failed")
	}
	// Sequences are not MVCC: refuse rather than seal a dump whose sequence
	// state differs from the inventory recorded under the snapshot.
	for _, seq := range inv.Sequences {
		var now SequenceState
		now.Name = seq.Name
		if err = db.QueryRowContext(ctx, `SELECT last_value,is_called FROM `+pgx.Identifier{schema.String, seq.Name}.Sanitize()).Scan(&now.LastValue, &now.IsCalled); err != nil || now != seq {
			return m, refuse("dump", "a sequence advanced during the backup; retry with a new output directory")
		}
	}
	if err = tx.Rollback(); err != nil {
		return m, refuse("dump", "snapshot close failed")
	}

	clock.begin("seal")
	if err = chmodPrivate(dump); err != nil {
		return m, refuse("seal", err.Error())
	}
	if err = createPrivateJSON(filepath.Join(o.Output, inventoryFile), inv); err != nil {
		return m, refuse("seal", err.Error())
	}
	// Read artifacts.json back with the verify and restore reader before
	// manifest.json marks the backup complete.
	if err = writeArtifacts(filepath.Join(o.Output, artifactsFile), artifactsRaw, artifacts); err != nil {
		return m, refuseErr("seal", err)
	}
	for _, name := range []string{dumpFile, inventoryFile, artifactsFile} {
		sum, n, err := hashProtected(filepath.Join(o.Output, name))
		if err != nil {
			return m, refuse("seal", err.Error())
		}
		m.Files[name] = FileDigest{sum, n}
	}
	// Do not publish a complete manifest if authority changed during pg_dump
	// or hashing. This also rechecks the exact receipt bytes pinned above.
	if _, current, err := loadInstallationAuthority(o.Config); err != nil || current != keys {
		return m, refuse("seal", "authority or recovery receipt changed during backup")
	}
	clock.end()
	m.Stages = clock.stages
	if err = createPrivateJSON(filepath.Join(o.Output, manifestFile), m); err != nil {
		return m, refuse("seal", err.Error())
	}
	return m, nil
}
