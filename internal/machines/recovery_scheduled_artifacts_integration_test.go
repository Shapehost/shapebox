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
	var schema, sourceDir, sourceSocket, sourceSystem, root string
	var dest recoveryDestination
	var status cprecovery.ScheduleStatus
	sealed := filepath.Join(retained, "backup.sealed")
	var skipped bool
	if !t.Run("schedule", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		dsn, socket, system := scheduledCluster(t)
		sourceSocket, sourceSystem = socket, system
		t.Setenv("SHAPEBOX_TEST_DATABASE_URL", dsn)
		sourceDir, root = recoveryDir(t), recoveryDir(t)
		src := seedRecoverySource(t, sourceDir)
		schema = src.schema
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
			PostgresBin: pg, VerifyDatabaseURLFile: verify, EncryptionKeyFile: key, Timeout: "5m",
			Retention: cprecovery.RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30},
		}
		status, err = (cprecovery.ScheduleRun{Config: cfg}).Run(t.Context())
		if err != nil || !status.Success || !status.Encrypted || status.RestoreCheck == nil || !status.RestoreCheck.Dropped {
			t.Fatal("scheduled backup", status.FailedStage, err)
		}
		if err = os.Rename(filepath.Join(root, status.Backup, "backup.sealed"), sealed); err != nil {
			t.Fatal(err)
		}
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
	opened := filepath.Join(recoveryDir(t), "backup")
	if got, err := cprecovery.OpenSealed(sealed, key, status.ManifestSHA256, opened); err != nil || got != status.ManifestSHA256 {
		t.Fatal("unseal", err)
	}
	v, err := cprecovery.VerifyBackup(opened)
	if err != nil || v.ManifestSHA256 != status.ManifestSHA256 || len(v.Artifacts.References) != 1 {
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
	if schemaExists(t, db, schema) {
		t.Fatal("missing chunks wrote target schema")
	}
	for _, p := range []string{fresh.cfg.NodeCACertFile, fresh.cfg.NodeCAKeyFile, fresh.cfg.ExecutionSigningKeyFile, fresh.cfg.RecoveryReceiptFile} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatal("refusal wrote recovery files", err)
		}
	}
	opts.Backends[backendKey] = store
	r, err := cprecovery.Restore(ctx, opts)
	if err != nil || !r.Completed || r.CleanupSyncUnconfirmed || r.Artifacts == nil || r.Artifacts.Verified != 1 ||
		r.Fencing == nil || r.Fencing.RevokedNodes < 1 || r.Fencing.RetiredCertificates < 1 || r.Fencing.RevokedSessions < 1 || r.Fencing.ExpiredBootstrap != 1 {
		t.Fatal("fenced recovery", err)
	}
	receipt, err := cprecovery.LoadReceipt(fresh.cfg.RecoveryReceiptFile)
	if err != nil || receipt.BackupManifestSHA256 != status.ManifestSHA256 || receipt.CheckConfig(fresh.cfg) != nil || receipt.CheckDatabase(ctx, db) != nil {
		t.Fatal("receipt mismatch", err)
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
	t.Logf("scheduled scratch check covered %d tables and %d rows, both 128 MiB disks rehashed after source removal in %s including refusal and target setup", status.RestoreCheck.Tables, status.RestoreCheck.Rows, time.Since(start))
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
