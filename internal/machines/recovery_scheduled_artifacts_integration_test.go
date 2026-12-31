//go:build integration && (darwin || linux)

package machines

import (
	"context"
	"crypto/rand"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/pgtestcluster"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// Never use a configured application database. Each subtest owns its cluster.
func scheduledCluster(t *testing.T) (dsn, socket, system string) {
	t.Helper()
	c := pgtestcluster.NewWithRoleLogins(t)
	conn, err := c.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	socket = conn.Config().Host
	return "postgres://postgres@/postgres?sslmode=disable&host=" + url.QueryEscape(socket), socket, c.Instance(t, t.Context()).System
}

// Only the scratch verifier may create databases. Register each login's
// cleanup before opening its connections or creating its restore target,
// so the owning database goes away before the role and then the cluster.
func scheduledLogin(t *testing.T, admin *sql.DB, dsn string, createDB bool) (string, string) {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || u.User.Username() != "postgres" || u.Query().Get("host") == "" {
		t.Fatal("expected disposable cluster administrator URL")
	}
	var random [32]byte
	rand.Read(random[:])
	role := "ac_disk_" + hex.EncodeToString(random[:8])
	password := hex.EncodeToString(random[8:])
	privilege := "NOCREATEDB"
	if createDB {
		privilege = "CREATEDB"
	}
	// The name and password contain only a fixed prefix and random hex.
	stmt := "CREATE ROLE " + role + " LOGIN NOSUPERUSER NOCREATEROLE NOREPLICATION NOBYPASSRLS " + privilege + " PASSWORD '" + password + "'"
	if _, err := admin.ExecContext(t.Context(), stmt); err != nil {
		t.Fatal("could not create disposable recovery login")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP ROLE "+role); err != nil {
			t.Error("recovery login cleanup failed")
		}
	})
	u.User = url.UserPassword(role, password)
	login := u.String()
	db := openTarget(t, login)
	var valid bool
	err = db.QueryRowContext(t.Context(), `SELECT current_user = $1 AND session_user = current_user
		AND rolcanlogin AND rolcreatedb = $2 AND NOT (rolsuper OR rolcreaterole OR rolreplication OR rolbypassrls)
		FROM pg_roles WHERE rolname = current_user`, role, createDB).Scan(&valid)
	if err != nil || !valid {
		t.Fatal("unexpected recovery login privileges")
	}
	return login, role
}

func scheduledTarget(t *testing.T, dsn, schema, origin string) (freshTarget, *sql.DB) {
	t.Helper()
	admin := openTarget(t, dsn)
	login, owner := scheduledLogin(t, admin, dsn, false)
	// Both private clusters use initdb --no-locale. Inherit the same C
	// locale even on runners that also provide en_US.utf8.
	target := newTargetWithLocale(t, admin, login, schema, origin, false)
	if _, err := admin.ExecContext(t.Context(), "ALTER DATABASE "+target.database+" OWNER TO "+owner); err != nil {
		t.Fatal("could not assign recovery database owner")
	}
	db := openTarget(t, target.dsn)
	var valid bool
	err := db.QueryRowContext(t.Context(), `SELECT current_user = $1 AND current_database() = $2
		AND pg_get_userbyid(datdba) = current_user FROM pg_database WHERE datname = current_database()`, owner, target.database).Scan(&valid)
	if err != nil || !valid {
		t.Fatal("unexpected recovery database owner")
	}
	return target, db
}

// Refuse one class of reads without mutating the retained object set.
type unavailableRecoveryChunks struct{ snapshotpublication.Backend }

func (b unavailableRecoveryChunks) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if strings.Contains(key, "/chunks/") {
		return nil, snapshotpublication.ErrNotFound
	}
	return b.Backend.Open(ctx, key)
}

// Flip one bit across all concurrent chunk reads. Keep the stream length,
// errors and underlying Close intact and leave the bucket unchanged for retry.
type corruptRecoveryChunks struct {
	snapshotpublication.Backend
	injected atomic.Bool
}

func (b *corruptRecoveryChunks) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	body, err := b.Backend.Open(ctx, key)
	if err != nil || !strings.Contains(key, "/chunks/") {
		return body, err
	}
	return &corruptRecoveryChunk{ReadCloser: body, injected: &b.injected}, nil
}

type corruptRecoveryChunk struct {
	io.ReadCloser
	injected *atomic.Bool
}

func (r *corruptRecoveryChunk) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 && r.injected.CompareAndSwap(false, true) {
		p[0] ^= 1
	}
	return n, err
}

// The caller provides a disposable loopback bucket and removes it afterwards.
// Neither the source database nor its object client survives the schedule step.
type RecoveryWorker func(snapshotpublication.Backend, string, *nodepki.Issuer, [2]*os.File) RecoveryDelivery

func CheckScheduledFencedDiskRecovery(t *testing.T, worker RecoveryWorker) {
	checkScheduledFencedDiskRecovery(t, worker, nil)
}

func checkScheduledFencedDiskRecovery(t *testing.T, worker RecoveryWorker, guest *recoveryGuest) {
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
	var fingerprint [32]byte
	// Read back the exact fixture identities independently of the receipt counts.
	checkAccess := func(t *testing.T, db *sql.DB, restored, fenced bool) {
		t.Helper()
		var sessionRevoked, expired, revoked, retired bool
		err := db.QueryRowContext(t.Context(), `SELECT
			s.revoked_at IS NOT NULL, b.expires_at <= clock_timestamp(),
			n.state = 'Revoked' AND n.revoked_at IS NOT NULL, c.status = 'retired'
			FROM nodes n JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
			CROSS JOIN auth_sessions s CROSS JOIN auth_bootstrap b
			WHERE n.id=$1 AND c.fingerprint=$2 AND c.status IN ('active','retired')
			  AND (n.state='Revoked') = (n.revoked_at IS NOT NULL)
			  AND s.id='dr-session' AND s.user_id='operator' AND s.expires_at > clock_timestamp()
			  AND b.singleton AND b.consumed_at IS NULL`, node, fingerprint[:]).
			Scan(&sessionRevoked, &expired, &revoked, &retired)
		if err != nil || sessionRevoked != restored || expired != restored || revoked != fenced || retired != fenced {
			t.Fatalf("unexpected access state restored=%t fenced=%t: %v", restored, fenced, err)
		}
	}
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
		src := seedRecoveryPair(t, sourceDir, true, guest)
		schema, origin = src.schema, src.cfg.ExternalOrigin
		fingerprint = sha256.Sum256(src.cert.Raw)
		if err := src.db.QueryRowContext(t.Context(), "SELECT id FROM nodes WHERE cert_fingerprint=$1", fingerprint[:]).Scan(&node); err != nil {
			t.Fatal(err)
		}
		checkAccess(t, src.db, false, false)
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
		verifier, _ := scheduledLogin(t, openTarget(t, dsn), dsn, true)
		writePrivate(t, verify, []byte(verifier+"\n"))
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
	truncateStart := time.Now()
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
	openStart := time.Now()
	opened := filepath.Join(recoveryDir(t), "backup")
	if got, err := cprecovery.OpenSealed(sealed, key, status.ManifestSHA256, opened); err != nil || got != status.ManifestSHA256 {
		t.Fatal("unseal", err)
	}
	v, err := cprecovery.VerifyBackupPinned(opened, status.ManifestSHA256)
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
	provisionStart := time.Now()
	dsn, _, system := scheduledCluster(t)
	if sourceSystem == system {
		t.Fatal("expected independent target")
	}
	fresh, db := scheduledTarget(t, dsn, schema, "https://recovered.dr.test")
	backendKey := cprecovery.BackendKey{ID: dest.ID, ConfigSHA256: ref.BackendConfigSHA256}
	opts := cprecovery.RestoreOptions{
		Backup: opened, BackupManifestSHA256: status.ManifestSHA256, TargetConfigPath: fresh.configPath, PostgresBin: pg,
		Mode: cprecovery.ModeFenced, SourceExecutionKey: cprecovery.SourceExecutionKeyRetained, Timeout: 5 * time.Minute,
		Backends: map[cprecovery.BackendKey]snapshotpublication.Backend{backendKey: unavailableRecoveryChunks{store}},
	}
	ctx := t.Context()
	refusalStart := time.Now()
	refused, err := cprecovery.Restore(ctx, opts)
	wantFailure := cprecovery.ArtifactFail{PublicationID: ref.PublicationID, Reason: "manifest or chunk missing"}
	if !errors.Is(err, cprecovery.ErrRefused) || refused.Completed || refused.Artifacts == nil || refused.Artifacts.Verified != 0 ||
		len(refused.Artifacts.Failures) != 1 || refused.Artifacts.Failures[0] != wantFailure {
		t.Fatal("missing chunks did not prevent recovery", err)
	}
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
	if !t.Run("corrupt_chunk", func(t *testing.T) {
		damaged := &corruptRecoveryChunks{Backend: store}
		bad := opts
		bad.Backends = map[cprecovery.BackendKey]snapshotpublication.Backend{backendKey: damaged}
		denied, err := cprecovery.Restore(t.Context(), bad)
		if !damaged.injected.Load() {
			t.Fatal("restore never read a chunk to corrupt", err)
		}
		want := cprecovery.ArtifactFail{PublicationID: ref.PublicationID, Reason: "manifest, chunk or disk digest mismatch or unavailable"}
		a := denied.Artifacts
		if !errors.Is(err, cprecovery.ErrRefused) || denied.Completed || a == nil || a.References != 1 ||
			a.Verified != 0 || a.LogicalMiB != 0 || len(a.Failures) != 1 || a.Failures[0] != want {
			t.Fatal("unexpected recovery result for corrupt chunk", err, a)
		}
		untouched(t, fresh, db)
	}) {
		return
	}
	if !t.Run("wrong_manifest", func(t *testing.T) {
		wrong := opts
		wrong.BackupManifestSHA256 = strings.Repeat("0", 64)
		denied, err := cprecovery.Restore(ctx, wrong)
		if !errors.Is(err, cprecovery.ErrRefused) || !strings.Contains(err.Error(), "manifest changed") || denied.Completed || denied.Artifacts != nil {
			t.Fatal("wrong recovery point reached artifact verification", err)
		}
		untouched(t, fresh, db)
	}) {
		return
	}
	restoreStart := time.Now()
	r, err := cprecovery.Restore(ctx, opts)
	restored := time.Now()
	if err != nil || !r.Completed || r.CleanupSyncUnconfirmed || r.Mode != cprecovery.ModeFenced ||
		r.SourceKeys == nil || *r.SourceKeys != expected || r.Keys.NodeCACertSHA256 == expected.NodeCACertSHA256 ||
		r.Keys.ExecutionSigningPublicKey == expected.ExecutionSigningPublicKey || r.Artifacts == nil || r.Artifacts.Verified != 1 ||
		r.Fencing == nil || r.Fencing.RevokedNodes < 1 || r.Fencing.RetiredCertificates < 1 || r.Fencing.RevokedSessions < 1 || r.Fencing.ExpiredBootstrap != 1 {
		t.Fatal("fenced recovery", err)
	}
	dumpBytes := v.Manifest.Files["metadata.dump"].Bytes
	if dumpBytes <= 0 || v.Manifest.PgDump == "" || r.Artifacts.References != 1 || r.Artifacts.LogicalMiB != 256 || len(r.Artifacts.Failures) != 0 {
		t.Fatal("unexpected scheduled disk recovery inventory")
	}
	stages, err := json.Marshal(r.Stages)
	if err != nil || len(r.Stages) == 0 {
		t.Fatal("missing scheduled disk restore stages", err)
	}
	verify := func(t *testing.T, target freshTarget, db *sql.DB, result cprecovery.Receipt) {
		t.Helper()
		ctx := t.Context()
		checkAccess(t, db, true, result.Mode == cprecovery.ModeFenced)
		var owned bool
		err := db.QueryRowContext(ctx, `SELECT pg_get_userbyid(nspowner) = current_user
			FROM pg_namespace WHERE nspname = $1`, schema).Scan(&owned)
		if err != nil || !owned {
			t.Fatal("restore login does not own the recovered schema")
		}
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
		if result.Mode == cprecovery.ModeFenced {
			if !t.Run("restore_admission", func(t *testing.T) {
				issuer, err := nodepki.Load(cfg.NodeCACertFile, cfg.NodeCAKeyFile)
				if err != nil {
					t.Fatal(err)
				}
				if worker == nil {
					checkRecoveredAdmission(t, db, signer, issuer, ref, func() { rehashRecoveryPair(t, store, ref) }, nil)
					return
				}
				if !t.Run("worker", func(t *testing.T) {
					disks := recoveryScratchPair(t, ref)
					deliver := worker(store, signer.PublicKey(), issuer, disks)
					if deliver == nil {
						t.Fatal("missing worker delivery")
					}
					cmd := checkRecoveredAdmission(t, db, signer, issuer, ref, nil, deliver)
					if guest != nil {
						// Only the fenced worker reaches this point, after reopening the
						// prepared journal and verifying the signed start grant.
						guest.command, guest.backup = cmd, status.ManifestSHA256
						for i, disk := range disks {
							if _, err := disk.ReadAt(guest.disks[i], 0); err != nil {
								t.Fatal("read recovered guest disk", err)
							}
						}
					}
					checkRecoveryScratchPair(t, disks, ref)
				}) {
					t.FailNow()
				}
			}) {
				t.FailNow()
			}
		} else {
			rehashRecoveryPair(t, store, set.References[0])
		}
	}
	verify(t, fresh, db, r)
	checked := time.Now()
	stamps := []time.Time{*status.SnapshotAt, start, truncateStart, openStart, provisionStart, refusalStart, restoreStart, restored, checked}
	for i := 1; i < len(stamps); i++ {
		if stamps[i].Before(stamps[i-1]) {
			t.Fatal("out of order scheduled disk measurement", i)
		}
	}
	t.Logf("scheduled disk inventory pg_dump=%q dump_bytes=%d tables=%d rows=%d references=%d verified=%d logical_mib=%d",
		v.Manifest.PgDump, dumpBytes, status.RestoreCheck.Tables, status.RestoreCheck.Rows, r.Artifacts.References, r.Artifacts.Verified, r.Artifacts.LogicalMiB)
	// End before takeover. Post-restore checks include admission probes and
	// both disk hashes. They do not measure first guest readiness.
	refusals := openStart.Sub(truncateStart) + restoreStart.Sub(refusalStart)
	t.Logf("scheduled disk rehearsal snapshot_age_at_loss=%s through_checks=%s custody=%s open_and_verify=%s provision=%s pre_restore_refusals=%s restore=%s post_restore_checks=%s stages=%s",
		start.Sub(*status.SnapshotAt), checked.Sub(start), truncateStart.Sub(start), provisionStart.Sub(openStart), refusalStart.Sub(provisionStart),
		refusals, restored.Sub(restoreStart), checked.Sub(restored), stages)

	t.Run("takeover", func(t *testing.T) {
		ctx := t.Context()
		target, db := scheduledTarget(t, dsn, schema, origin)
		takeover := cprecovery.RestoreOptions{
			Backup: opened, BackupManifestSHA256: status.ManifestSHA256, TargetConfigPath: target.configPath, PostgresBin: pg,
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
		verify(t, target, db, result)
	})
}

func rehashRecoveryPair(t *testing.T, store snapshotpublication.Backend, recovered cprecovery.ArtifactReference) {
	t.Helper()
	engine, err := snapshotpublication.New(store)
	if err != nil {
		t.Fatal(err)
	}
	disks := recoveryScratchPair(t, recovered)
	if _, err := engine.RestoreVersionedPinnedToScratch(t.Context(), recovered.Source, recovered.PublicationID, recovered.ManifestVersion, recovered.ManifestSHA256, disks[0], disks[1]); err != nil {
		t.Fatal(err)
	}
	checkRecoveryScratchPair(t, disks, recovered)
}

func recoveryScratchPair(t *testing.T, recovered cprecovery.ArtifactReference) [2]*os.File {
	t.Helper()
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
	return [2]*os.File{disk("root", recovered.Source.Root.Bytes), disk("data", recovered.Source.Data.Bytes)}
}

func checkRecoveryScratchPair(t *testing.T, disks [2]*os.File, recovered cprecovery.ArtifactReference) {
	t.Helper()
	rootDisk, dataDisk := disks[0], disks[1]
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
