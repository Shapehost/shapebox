//go:build integration && (darwin || linux)

package machines

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/pgtestcluster"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// Never use a configured application database. Each subtest owns its cluster.
func scheduledCluster(t *testing.T) (dsn, socket, system string) {
	t.Helper()
	c := pgtestcluster.New(t)
	conn, err := c.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	socket = conn.Config().Host
	return "postgres://postgres@/postgres?sslmode=disable&host=" + url.QueryEscape(socket), socket, c.Instance(t, t.Context()).System
}

// Refuse one class of reads without mutating the retained object set.
type unavailableRecoveryChunks struct{ snapshotpublication.Backend }

func (b unavailableRecoveryChunks) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if strings.Contains(key, "/chunks/") {
		return nil, snapshotpublication.ErrNotFound
	}
	return b.Backend.Open(ctx, key)
}

// The caller provides a disposable loopback bucket and removes it afterwards.
// Neither the source database nor its object client survives the schedule step.
func TestScheduledFencedDiskRecovery(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_RECOVERY_DISKS") != "1" {
		t.Skip("requires disposable loopback S3 bucket and PostgreSQL 16 tools")
	}
	endpoint := os.Getenv("SHAPEBOX_TEST_S3_ENDPOINT")
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() != "127.0.0.1" || u.Port() == "" || endpoint != "http://127.0.0.1:"+u.Port() {
		t.Fatal("expected disposable loopback S3 endpoint")
	}
	pg := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	retained := recoveryDir(t)
	key := filepath.Join(recoveryDir(t), "wrapping.key")
	if err := cprecovery.GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	wrap := filepath.Join(recoveryDir(t), "custody.key")
	if err := cprecovery.GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(recoveryDir(t), "custody.bundle")
	var expected cprecovery.KeyIdentity
	var schema, sourceDir, sourceSocket, sourceSystem, root, origin, node string
	var dest recoveryDestination
	var status cprecovery.ScheduleStatus
	// Exercise the real hook contract with a private local destination.
	// This fixture does not establish independent off-site durability.
	hook := filepath.Join(retained, "copy")
	const script = `#!/bin/sh
set -eu
umask 077
test "$#" = 1 && test "$1" = "$SHAPEBOX_BACKUP_ENTRY" || exit 13
cd "${0%/*}"
mkdir "$SHAPEBOX_BACKUP_NAME"
cd "$SHAPEBOX_BACKUP_NAME"
cp "$SHAPEBOX_BACKUP_SEALED" backup.sealed
cp "$SHAPEBOX_BACKUP_RECORD" verification.json
`
	if err := os.WriteFile(hook, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	var recordPin [32]byte
	var skipped bool
	if !t.Run("schedule", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		dsn, socket, system := scheduledCluster(t)
		sourceSocket, sourceSystem = socket, system
		t.Setenv("SHAPEBOX_TEST_DATABASE_URL", dsn)
		sourceDir, root = recoveryDir(t), recoveryDir(t)
		src := seedRecoverySource(t, sourceDir)
		schema, origin = src.schema, src.cfg.ExternalOrigin
		if err := src.db.QueryRowContext(t.Context(), "SELECT id FROM nodes WHERE state <> 'Revoked' ORDER BY id LIMIT 1").Scan(&node); err != nil {
			t.Fatal(err)
		}
		identity := filepath.Join(sourceDir, "identity.json")
		var err error
		expected, err = cprecovery.ExportKeysWithIdentity(src.cfg, wrap, bundle, identity)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(sourceDir, "publication-backend.json"))
		var backend struct {
			Destination recoveryDestination `json:"destination"`
		}
		if err != nil || json.Unmarshal(raw, &backend) != nil || backend.Destination.Endpoint != endpoint {
			t.Fatal("source publication destination")
		}
		dest = backend.Destination
		verify := filepath.Join(sourceDir, "verify.url")
		writePrivate(t, verify, []byte(dsn+"\n"))
		cfg := cprecovery.ScheduleConfig{
			Version: 1, ServerConfig: writeServerConfig(t, sourceDir, src.cfg), BackupRoot: root,
			PostgresBin: pg, VerifyDatabaseURLFile: verify, EncryptionKeyFile: key, CustodyIdentityFile: identity, Timeout: "5m",
			Offsite:   &cprecovery.OffsiteHook{Command: hook, Timeout: "1m"},
			Retention: cprecovery.RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30},
		}
		status, err = (cprecovery.ScheduleRun{Config: cfg}).Run(t.Context())
		if err != nil || !status.Success || !status.Encrypted || status.SnapshotAt == nil ||
			status.Offsite.Result != "succeeded" || status.Offsite.LastSuccessAt == nil ||
			status.KeyIdentity == nil || status.KeyIdentity.Result != cprecovery.KeyIdentityExported ||
			status.RestoreCheck == nil || !status.RestoreCheck.Dropped {
			t.Fatal("scheduled backup", status.FailedStage, err)
		}
		record, err := os.ReadFile(filepath.Join(root, status.Backup, "verification.json"))
		if err != nil {
			t.Fatal(err)
		}
		recordPin = sha256.Sum256(record)
	}) {
		return
	}
	if skipped {
		t.Skip("source scheduling fixture unavailable")
	}
	for _, path := range []string{sourceSocket, sourceDir, root} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("source survived schedule", path, err)
		}
	}
	start := time.Now()
	bundleBytes, err := os.ReadFile(bundle)
	bundlePin := sha256.Sum256(bundleBytes)
	if err != nil || status.KeyIdentity.BundleSHA256 != hex.EncodeToString(bundlePin[:]) {
		t.Fatal("scheduled custody bundle mismatch", err)
	}
	entry := filepath.Join(retained, status.Backup)
	sealed := filepath.Join(entry, "backup.sealed")
	recordBytes, err := os.ReadFile(filepath.Join(entry, "verification.json"))
	var record cprecovery.BackupRecord
	if err != nil || sha256.Sum256(recordBytes) != recordPin || json.Unmarshal(recordBytes, &record) != nil ||
		!record.Encrypted || record.Name != status.Backup || record.ManifestSHA256 != status.ManifestSHA256 ||
		!record.SnapshotAt.Equal(*status.SnapshotAt) || record.RestoreCheck != *status.RestoreCheck || len(record.Files) != 1 {
		t.Fatal("copied verification record mismatch", err)
	}
	payload := record.Files["backup.sealed"]
	f, err := os.Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	n, err := io.Copy(digest, f)
	if closeErr := f.Close(); err != nil || closeErr != nil || n < 2 || n != payload.Bytes || hex.EncodeToString(digest.Sum(nil)) != payload.SHA256 {
		t.Fatal("copied sealed payload mismatch", err, closeErr)
	}
	// Lose only the final byte. A complete tar payload without a complete
	// sealed envelope must not publish a usable manifest.
	if !t.Run("truncated_copy", func(t *testing.T) {
		src, err := os.Open(sealed)
		if err != nil {
			t.Fatal(err)
		}
		defer src.Close()
		partial, err := os.CreateTemp(recoveryDir(t), "partial")
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.CopyN(partial, src, n-1)
		if closeErr := partial.Close(); err != nil || closeErr != nil {
			t.Fatal("truncate fixture", err, closeErr)
		}
		out := filepath.Join(recoveryDir(t), "backup")
		if _, err := cprecovery.OpenSealed(partial.Name(), key, status.ManifestSHA256, out); !errors.Is(err, cprecovery.ErrRefused) || !strings.Contains(err.Error(), "truncated") {
			t.Fatal("expected truncated copy refusal", err)
		}
		if _, err := os.Lstat(filepath.Join(out, "manifest.json")); !os.IsNotExist(err) {
			t.Fatal("truncated copy published a manifest", err)
		}
	}) {
		return
	}
	opened := filepath.Join(recoveryDir(t), "backup")
	if got, err := cprecovery.OpenSealed(sealed, key, status.ManifestSHA256, opened); err != nil || got != status.ManifestSHA256 {
		t.Fatal("unseal", err)
	}
	v, err := cprecovery.VerifyBackup(opened)
	if err != nil || v.ManifestSHA256 != status.ManifestSHA256 || v.Manifest.Keys != expected || len(v.Artifacts.References) != 1 {
		t.Fatal("backup reference", err)
	}
	ref := v.Artifacts.References[0]
	raw, err := json.Marshal(dest)
	sum := sha256.Sum256(raw)
	if err != nil || ref.BackendConfigSHA256 != hex.EncodeToString(sum[:]) || ref.BackendID != dest.ID || ref.BackendScope != dest.Scope {
		t.Fatal("unexpected recovery destination")
	}
	store, err := snapshotstore.New(snapshotstore.Config{
		Bucket: dest.Bucket, Prefix: dest.Prefix, Region: dest.Region,
		Endpoint: dest.Endpoint, AllowLoopbackHTTP: dest.AllowLoopbackHTTP,
	}, aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: os.Getenv("SHAPEBOX_TEST_S3_ACCESS_KEY"), SecretAccessKey: os.Getenv("SHAPEBOX_TEST_S3_SECRET_KEY")}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	dsn, _, system := scheduledCluster(t)
	if sourceSystem == system {
		t.Fatal("expected independent target")
	}
	// Both private clusters use initdb --no-locale. Inherit the same C
	// locale even on runners that also provide en_US.utf8.
	fresh := newTargetWithLocale(t, openTarget(t, dsn), dsn, schema, "https://recovered.dr.test", false)
	backendKey := cprecovery.BackendKey{ID: dest.ID, ConfigSHA256: ref.BackendConfigSHA256}
	opts := cprecovery.RestoreOptions{
		Backup: opened, TargetConfigPath: fresh.configPath, PostgresBin: pg,
		Mode: cprecovery.ModeFenced, SourceExecutionKey: cprecovery.SourceExecutionKeyRetained, Timeout: 5 * time.Minute,
		Backends: map[cprecovery.BackendKey]snapshotpublication.Backend{backendKey: unavailableRecoveryChunks{store}},
	}
	ctx := t.Context()
	refused, err := cprecovery.Restore(ctx, opts)
	wantFailure := cprecovery.ArtifactFail{PublicationID: ref.PublicationID, Reason: "manifest or chunk missing"}
	if !errors.Is(err, cprecovery.ErrRefused) || refused.Completed || refused.Artifacts == nil || refused.Artifacts.Verified != 0 ||
		len(refused.Artifacts.Failures) != 1 || refused.Artifacts.Failures[0] != wantFailure {
		t.Fatal("missing chunks did not prevent recovery", err)
	}
	db := openTarget(t, fresh.dsn)
	untouched := func(t *testing.T, target freshTarget, db *sql.DB) {
		t.Helper()
		if schemaExists(t, db, schema) {
			t.Fatal("refusal wrote target schema")
		}
		for _, p := range []string{target.cfg.NodeCACertFile, target.cfg.NodeCAKeyFile, target.cfg.ExecutionSigningKeyFile, target.cfg.RecoveryReceiptFile} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatal("refusal wrote recovery files", err)
			}
		}
	}
	untouched(t, fresh, db)
	opts.Backends[backendKey] = store
	r, err := cprecovery.Restore(ctx, opts)
	if err != nil || !r.Completed || r.CleanupSyncUnconfirmed || r.Mode != cprecovery.ModeFenced ||
		r.SourceKeys == nil || *r.SourceKeys != expected || r.Keys.NodeCACertSHA256 == expected.NodeCACertSHA256 ||
		r.Keys.ExecutionSigningPublicKey == expected.ExecutionSigningPublicKey || r.Artifacts == nil || r.Artifacts.Verified != 1 ||
		r.Fencing == nil || r.Fencing.RevokedNodes < 1 || r.Fencing.RetiredCertificates < 1 || r.Fencing.RevokedSessions < 1 || r.Fencing.ExpiredBootstrap != 1 {
		t.Fatal("fenced recovery", err)
	}
	verify := func(t *testing.T, target freshTarget, db *sql.DB, result cprecovery.Receipt) {
		t.Helper()
		ctx := t.Context()
		// Pin the successful return value independently of the installed bytes.
		raw, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		pin := sha256.Sum256(append(raw, '\n'))
		cfg := target.cfg
		cfg.RecoveryReceiptSHA256 = hex.EncodeToString(pin[:])
		receipt, err := cprecovery.LoadConfiguredReceipt(cfg)
		if err != nil || receipt.BackupManifestSHA256 != status.ManifestSHA256 || !receipt.SourceSnapshotAt.Equal(*status.SnapshotAt) ||
			receipt.CheckDatabase(ctx, db) != nil {
			t.Fatal("receipt mismatch", err)
		}
		// Removing only the final newline preserves valid JSON but breaks the pin.
		changed := cfg
		changed.RecoveryReceiptFile = filepath.Join(recoveryDir(t), "changed.json")
		writePrivate(t, changed.RecoveryReceiptFile, raw)
		if _, err := cprecovery.LoadReceipt(changed.RecoveryReceiptFile); err != nil {
			t.Fatal("expected valid unpinned receipt", err)
		}
		if _, err := cprecovery.LoadConfiguredReceipt(changed); err == nil {
			t.Fatal("accepted changed receipt with original pin")
		}
		ca, err := os.ReadFile(cfg.NodeCACertFile)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := executiongrant.LoadSigner(cfg.ExecutionSigningKeyFile)
		if err != nil || receipt.CheckKeys(ca, signer.PublicKey()) != nil {
			t.Fatal("installed authority mismatch", err)
		}
		checkRecoveryPublication(t, ctx, db, ref)
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		set, err := cprecovery.CollectArtifacts(ctx, tx, schema)
		if err != nil || len(set.References) != 1 || set.References[0] != ref {
			t.Fatal("restored publication identity", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		rehashRecoveryPair(t, store, set.References[0])
	}
	verify(t, fresh, db, r)
	t.Logf("scheduled scratch check covered %d tables and %d rows, both 128 MiB disks rehashed after source removal in %s including refusal and target setup", status.RestoreCheck.Tables, status.RestoreCheck.Rows, time.Since(start))

	t.Run("takeover", func(t *testing.T) {
		ctx := t.Context()
		target := newTargetWithLocale(t, openTarget(t, dsn), dsn, schema, origin, false)
		db := openTarget(t, target.dsn)
		takeover := cprecovery.RestoreOptions{
			Backup: opened, TargetConfigPath: target.configPath, PostgresBin: pg,
			Mode: cprecovery.ModeTakeover, KeyBundle: bundle, WrappingKey: wrap,
			Timeout: 5 * time.Minute, Backends: opts.Backends,
		}
		refused, err := cprecovery.Restore(ctx, takeover)
		if !errors.Is(err, cprecovery.ErrRefused) || !strings.Contains(err.Error(), ": identity:") || refused.Completed {
			t.Fatal("expected takeover refusal without fencing evidence", err)
		}
		untouched(t, target, db)
		evidence, err := json.Marshal(cprecovery.Attestation{
			Version: 1, BackupManifestSHA256: status.ManifestSHA256, OriginalOrigin: origin,
			OriginalFencedBy: "disposable source cluster removed", OriginalFencedAt: start.UTC(), NoWritesAfterBackup: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		takeover.AttestationPath = filepath.Join(recoveryDir(t), "attestation.json")
		writePrivate(t, takeover.AttestationPath, evidence)
		digest := sha256.Sum256(evidence)
		result, err := cprecovery.Restore(ctx, takeover)
		if err != nil || !result.Completed || result.CleanupSyncUnconfirmed || result.Mode != cprecovery.ModeTakeover ||
			result.Keys != expected || result.AttestationSHA256 != hex.EncodeToString(digest[:]) ||
			result.Artifacts == nil || result.Artifacts.Verified != 1 || result.Fencing == nil ||
			result.Fencing.RevokedNodes != 0 || result.Fencing.RetiredCertificates != 0 ||
			result.Fencing.RevokedSessions < 1 || result.Fencing.ExpiredBootstrap != 1 {
			t.Fatal("takeover recovery", err)
		}
		var active bool
		if err := db.QueryRowContext(ctx, "SELECT state <> 'Revoked' FROM nodes WHERE id=$1", node).Scan(&active); err != nil || !active {
			t.Fatal("takeover lost source node", err)
		}
		verify(t, target, db, result)
	})
}

func rehashRecoveryPair(t *testing.T, store snapshotpublication.Backend, recovered cprecovery.ArtifactReference) {
	t.Helper()
	engine, err := snapshotpublication.New(store)
	if err != nil {
		t.Fatal(err)
	}
	scratch := recoveryDir(t)
	disk := func(name string, size int64) *os.File {
		t.Helper()
		if size != 128<<20 {
			t.Fatal("unexpected fixture disk size")
		}
		f, err := os.CreateTemp(scratch, name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		if err := f.Truncate(size); err != nil {
			t.Fatal(err)
		}
		return f
	}
	rootDisk := disk("root", recovered.Source.Root.Bytes)
	dataDisk := disk("data", recovered.Source.Data.Bytes)
	if _, err := engine.RestoreVersionedPinnedToScratch(t.Context(), recovered.Source, recovered.PublicationID, recovered.ManifestVersion, recovered.ManifestSHA256, rootDisk, dataDisk); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[*os.File]string{rootDisk: recovered.Source.Root.SHA256, dataDisk: recovered.Source.Data.SHA256} {
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		disk, err := os.Open(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.New()
		n, err := io.Copy(digest, disk)
		disk.Close()
		if err != nil || n != 128<<20 || hex.EncodeToString(digest.Sum(nil)) != want {
			t.Fatal("reconstructed disk mismatch", n, err)
		}
	}
}
