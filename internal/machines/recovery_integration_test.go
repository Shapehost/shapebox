//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/operations"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
	"github.com/shapehost/shapebox/migrations"
)

// recoveryMemoryBackend is used when no local S3 fixture is configured and to
// inject missing objects independently of the real fixture.
type recoveryMemoryBackend struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (b *recoveryMemoryBackend) PutIfAbsent(_ context.Context, key string, body io.Reader, size int64) error {
	raw, err := io.ReadAll(body)
	if err != nil || int64(len(raw)) != size {
		return errors.New("short body")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.objects[key]; !ok {
		b.objects[key] = raw
	}
	return nil
}
func (b *recoveryMemoryBackend) Open(_ context.Context, key string) (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	raw, ok := b.objects[key]
	if !ok {
		return nil, snapshotpublication.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(bytes.Clone(raw))), nil
}

// teeBackend writes to the configured fixture and records a private copy so
// negative cases can remove objects without touching the fixture.
type teeBackend struct {
	primary snapshotpublication.Backend
	copy    *recoveryMemoryBackend
}

func (t teeBackend) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	raw, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if err = t.copy.PutIfAbsent(ctx, key, bytes.NewReader(raw), size); err != nil {
		return err
	}
	return t.primary.PutIfAbsent(ctx, key, bytes.NewReader(raw), size)
}
func (t teeBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	return t.primary.Open(ctx, key)
}

// recoveryDestination mirrors publicationconfig.Destination field for field so
// the seeded backend identity equals the one the CLI derives from its file
// (publicationconfig imports this package and cannot be imported here).
type recoveryDestination struct {
	Version           int    `json:"version"`
	ID                string `json:"id"`
	Scope             string `json:"scope"`
	Endpoint          string `json:"endpoint"`
	Bucket            string `json:"bucket"`
	Prefix            string `json:"prefix"`
	Region            string `json:"region"`
	AllowLoopbackHTTP bool   `json:"allow_loopback_http"`
	Contract          string `json:"contract"`
}

func recoveryBackend(t *testing.T) (snapshotpublication.Backend, *recoveryMemoryBackend, *recoveryDestination) {
	mem := &recoveryMemoryBackend{objects: map[string][]byte{}}
	endpoint := os.Getenv("SHAPEBOX_TEST_S3_ENDPOINT")
	if endpoint == "" {
		return mem, mem, nil
	}
	var random [8]byte
	rand.Read(random[:])
	d := &recoveryDestination{Version: 1, ID: "lab-store", Scope: "local", Endpoint: endpoint, Bucket: os.Getenv("SHAPEBOX_TEST_S3_BUCKET"), Prefix: "dr-" + hex.EncodeToString(random[:]), Region: "us-east-1", AllowLoopbackHTTP: strings.HasPrefix(endpoint, "http://127.0.0.1"), Contract: "s3-conditional-sha256-v1"}
	store, err := snapshotstore.New(snapshotstore.Config{Bucket: d.Bucket, Prefix: d.Prefix, Region: d.Region, Endpoint: d.Endpoint, AllowLoopbackHTTP: d.AllowLoopbackHTTP},
		aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: os.Getenv("SHAPEBOX_TEST_S3_ACCESS_KEY"), SecretAccessKey: os.Getenv("SHAPEBOX_TEST_S3_SECRET_KEY")}, nil
		}))
	if err != nil {
		t.Fatal("invalid S3 fixture configuration")
	}
	t.Cleanup(store.Close)
	return teeBackend{store, mem}, mem, d
}

func recoveryDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func writePrivate(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func withSearchPath(t *testing.T, raw, database, schema string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal("database URL must be a URL")
	}
	if database != "" {
		u.Path = "/" + database
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

func writeServerConfig(t *testing.T, dir string, c config.Config) string {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "server.json")
	writePrivate(t, p, raw)
	return p
}

type freshTarget struct {
	dir, configPath, dsn, database string
	cfg                            config.Config
}

// newTarget creates a separate empty database and a target installation
// directory whose key and receipt paths do not yet exist.
func newTarget(t *testing.T, admin *sql.DB, adminURL, schema, origin string) freshTarget {
	t.Helper()
	return newTargetWithLocale(t, admin, adminURL, schema, origin, true)
}

func newTargetWithLocale(t *testing.T, admin *sql.DB, adminURL, schema, origin string, preferUS bool) freshTarget {
	t.Helper()
	var random [8]byte
	rand.Read(random[:])
	name := "ac_dr_" + hex.EncodeToString(random[:])
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	create := "CREATE DATABASE " + name
	query := create
	if preferUS {
		query += " TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'en_US.utf8' LC_CTYPE 'en_US.utf8'"
	}
	_, err := admin.ExecContext(ctx, query)
	if err != nil && preferUS {
		_, err = admin.ExecContext(ctx, create)
	}
	if err != nil {
		t.Fatal("target database creation failed")
	}
	t.Cleanup(func() {
		c, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if _, err := admin.ExecContext(c, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)"); err != nil {
			t.Error("restore target cleanup failed", err)
		}
	})
	dir := recoveryDir(t)
	keys := filepath.Join(dir, "keys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	ft := freshTarget{dir: dir, database: name, dsn: withSearchPath(t, adminURL, name, schema)}
	writePrivate(t, filepath.Join(dir, "database-url"), []byte(ft.dsn+"\n"))
	ft.cfg = config.Config{Listen: "127.0.0.1:9443", ExternalOrigin: origin, DatabaseURLFile: filepath.Join(dir, "database-url"), TLSCertFile: filepath.Join(dir, "tls.crt"), TLSKeyFile: filepath.Join(dir, "tls.key"),
		NodeCACertFile: filepath.Join(keys, "node-ca.crt"), NodeCAKeyFile: filepath.Join(keys, "node-ca.key"), ExecutionSigningKeyFile: filepath.Join(keys, "execution.key"), RecoveryReceiptFile: filepath.Join(dir, "restore-receipt.json")}
	ft.configPath = writeServerConfig(t, dir, ft.cfg)
	return ft
}

func openTarget(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { db.Close() })
	return db
}

func schemaExists(t *testing.T, db *sql.DB, schema string) bool {
	var exists bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	return exists
}

type recoverySource struct {
	cert       *x509.Certificate
	operation  string
	dir        string
	db         *sql.DB
	ctx        context.Context
	schema     string
	cfg        config.Config
	caCert     []byte
	backend    snapshotpublication.Backend
	mem        *recoveryMemoryBackend
	pubBackend PublicationBackend
}

// seedRecoverySource builds a source installation through the product
// admission, snapshot and publication flows with one remotely durable
// publication, a live session and protected installation files in dir.
func seedRecoverySource(t *testing.T, dir string) recoverySource {
	t.Helper()
	return seedRecoveryPublication(t, dir, false)
}

// recoveryGuest is test data only. The source stop, node qualifications and
// helper are simulated even when the publication contains formatted disks.
type recoveryGuest struct {
	pins    hostruntime.RuntimeArtifacts
	pin     string
	clean   [2]hostruntime.FilesystemCleanEvidence
	disks   [2][]byte
	command *Command
	backup  string
}

func seedRecoveryPublication(t *testing.T, dir string, initrd bool) recoverySource {
	t.Helper()
	return seedRecoveryPair(t, dir, initrd, nil)
}

func seedRecoveryPair(t *testing.T, dir string, initrd bool, guest *recoveryGuest) recoverySource {
	t.Helper()
	s, db, ctx, cert, c := snapshotFixtureForPair(t, initrd, true, guest)
	backend, mem, destination := recoveryBackend(t)
	t.Log("artifact backend is local S3 fixture:", destination != nil)

	var root, data []byte
	if guest == nil {
		// Mostly-zero extents keep the default upload small.
		root, data = make([]byte, 128<<20), make([]byte, 128<<20)
		copy(root, bytes.Repeat([]byte("agents-cloud-root"), 1<<16))
		copy(data[64<<20:], bytes.Repeat([]byte("data"), 1<<18))
	} else {
		root, data = guest.disks[0], guest.disks[1]
		defer clear(root)
		defer clear(data)
	}
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	r, _, err := s.CreateSnapshot(ctx, "operator", "project", c.MachineID, "dr-source")
	if err != nil {
		t.Fatal(err)
	}
	m := hostruntime.SnapshotManifest{Version: 1, Command: r.Command, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: int64(len(root)), SHA256: sum(root)}, Data: hostruntime.SnapshotDisk{Bytes: int64(len(data)), SHA256: sum(data)}, CreatedAt: r.Command.IssuedAt.Add(time.Millisecond)}
	if _, _, err = s.CompleteSnapshot(ctx, cert, hostruntime.SnapshotResult{Version: 1, OperationID: r.CreateOperationID, CommandSHA256: r.Command.SHA256(), SnapshotID: r.ID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{RemoteMiB: 2048, PendingLimit: 8}); err != nil {
		t.Fatal(err)
	}
	pubBackend := PublicationBackend{ID: "lab-store", ConfigSHA256: strings.Repeat("a", 64), Scope: "local", Enabled: true}
	if destination != nil {
		raw, _ := json.Marshal(destination)
		pubBackend.ConfigSHA256 = sum(raw)
		creds := filepath.Join(dir, "publication-credentials.json")
		credRaw, _ := json.Marshal(map[string]string{"access_key_id": os.Getenv("SHAPEBOX_TEST_S3_ACCESS_KEY"), "secret_access_key": os.Getenv("SHAPEBOX_TEST_S3_SECRET_KEY")})
		writePrivate(t, creds, credRaw)
		fileRaw, _ := json.Marshal(map[string]any{"destination": destination, "credentials_file": creds})
		writePrivate(t, filepath.Join(dir, "publication-backend.json"), fileRaw)
	}
	p, _, err := s.CreatePublication(ctx, "operator", "project", r.ID, "dr-publish", pubBackend)
	if err != nil {
		t.Fatal(err)
	}
	command, err := s.NextPublication(ctx, cert, pubBackend)
	if err != nil || command == nil {
		t.Fatal("publication dispatch", err)
	}
	engine, _ := snapshotpublication.New(backend)
	published, err := engine.Publish(ctx, p.Source, p.ID, bytes.NewReader(root), bytes.NewReader(data))
	if err != nil {
		t.Fatal("publish", err)
	}
	if _, _, err = s.CompletePublication(ctx, cert, PublicationResult{Command: *command, ManifestSHA256: published.ManifestSHA256}); err != nil {
		t.Fatal(err)
	}
	// A live browser session the restored installation must not honour.
	if _, err = db.ExecContext(ctx, `INSERT INTO auth_sessions(id,user_id,token_hash,expires_at) VALUES('dr-session','operator',$1,now()+interval '1 hour')`, bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	// A live, unconsumed administrator bootstrap token must not stay usable.
	if _, err = db.ExecContext(ctx, `INSERT INTO auth_bootstrap(singleton,token_hash,expires_at) VALUES(true,$1,now()+interval '1 hour') ON CONFLICT (singleton) DO UPDATE SET token_hash=EXCLUDED.token_hash,expires_at=EXCLUDED.expires_at,consumed_at=NULL`, bytes.Repeat([]byte{9}, 32)); err != nil {
		t.Fatal(err)
	}
	var schema string
	if err = db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	cfg, caCert := recoverySourceConfig(t, dir, schema)
	return recoverySource{cert: cert, operation: c.OperationID, dir: dir, db: db, ctx: ctx, schema: schema, cfg: cfg, caCert: caCert, backend: backend, mem: mem, pubBackend: pubBackend}
}

func recoverySourceConfig(t *testing.T, dir, schema string) (config.Config, []byte) {
	t.Helper()
	caCert, caKey, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(caKey)
	signer, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(signer)
	cfg := config.Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://original.dr.test", DatabaseURLFile: filepath.Join(dir, "database-url"), TLSCertFile: filepath.Join(dir, "tls.crt"), TLSKeyFile: filepath.Join(dir, "tls.key"),
		NodeCACertFile: filepath.Join(dir, "node-ca.crt"), NodeCAKeyFile: filepath.Join(dir, "node-ca.key"), ExecutionSigningKeyFile: filepath.Join(dir, "execution.key")}
	writePrivate(t, cfg.DatabaseURLFile, []byte(withSearchPath(t, os.Getenv("SHAPEBOX_TEST_DATABASE_URL"), "", schema)))
	writePrivate(t, cfg.NodeCACertFile, caCert)
	writePrivate(t, cfg.NodeCAKeyFile, caKey)
	writePrivate(t, cfg.ExecutionSigningKeyFile, signer)
	return cfg, caCert
}

// compactedRecoveryAnchor is §5 item 9 of
// docs/qualification-anchor-retention.md: one accepted generation of the
// source's node, compacted into the anchor ledger before the backup.
type compactedRecoveryAnchor struct {
	node, generation string
	host             hostruntime.HostGeneration
	hostRaw          []byte
}

func seedCompactedRecoveryAnchor(t *testing.T, ctx context.Context, db *sql.DB) compactedRecoveryAnchor {
	t.Helper()
	var a compactedRecoveryAnchor
	if err := db.QueryRowContext(ctx, `SELECT id FROM nodes ORDER BY id LIMIT 1`).Scan(&a.node); err != nil {
		t.Fatal(err)
	}
	prior := restartReceiptFixture(t)
	prior.HostGeneration.CgroupInode = 515151
	prior.OperationID = strings.Repeat("d", 32)
	raw, digest := sealRestartReceipt(t, &prior)
	if _, err := db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,issued_at,expires_at,receipt_sha256,receipt,accepted_at,valid_until) VALUES($1,$2,$1,1,$3,clock_timestamp()-interval '3 days',clock_timestamp()-interval '3 days'+interval '5 minutes',$4,$5::jsonb,clock_timestamp()-interval '3 days'+interval '16 seconds',clock_timestamp()-interval '3 days'+interval '15 minutes')`, prior.OperationID, a.node, prior.GenerationSHA256, digest, string(raw)); err != nil {
		t.Fatal(err)
	}
	compactQualificationForTest(t, ctx, db, prior.OperationID, 0)
	a.generation, a.host = prior.GenerationSHA256, *prior.HostGeneration
	a.hostRaw, _ = json.Marshal(prior.HostGeneration)
	a.check(t, ctx, db)
	return a
}

// check reads the compacted generation through every historical reader
// (R1's ledger path, the R2/R3 pair reader, the R4 set) and checks that the
// ledger row, its digest and tombstone, and the ledger guards are present.
func (a compactedRecoveryAnchor) check(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if g, err := restartPriorGeneration(ctx, tx, a.node, a.generation); err != nil || !reflect.DeepEqual(g, a.host) {
		t.Fatal("restart's ledger read of the compacted generation", err)
	}
	if pair, err := acceptedQualificationPair(ctx, tx, a.node, a.generation, a.hostRaw); err != nil || !pair {
		t.Fatal("pair reader of the compacted generation", pair, err)
	}
	set, err := rebootOldBootGenerations(ctx, tx, a.node, a.host.BootID, a.host.WorkspaceDevice, a.host.WorkspaceInode)
	found := false
	for _, g := range set {
		found = found || g == a.generation
	}
	if err != nil || !found {
		t.Fatal("v3 set of the compacted generation", set, err)
	}
	var live, ledger, guards int
	if err = tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_qualifications WHERE node_id=$1 AND generation_sha256=$2),(SELECT count(*) FROM node_qualification_anchors a JOIN node_qualification_tombstones t ON t.node_id=a.node_id AND t.id=a.challenge_id WHERE a.node_id=$1 AND a.generation_sha256=$2 AND a.host_generation_digest=encode(sha256(convert_to(a.host_generation::text,'UTF8')),'hex')),(SELECT count(*) FROM pg_trigger WHERE tgrelid='node_qualification_anchors'::regclass AND NOT tgisinternal AND tgenabled='O')`, a.node, a.generation).Scan(&live, &ledger, &guards); err != nil || live != 0 || ledger != 1 || guards != 4 {
		t.Fatal("compacted generation's rows and guards", live, ledger, guards, err)
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM node_qualification_anchors`); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatal("ledger delete accepted", err)
	}
}

// The real snapshot source submitted a running report and a stopped report.
// Losing the first notification must not lose the receipt or bypass fencing.
func pruneRecoveryReports(t *testing.T, src recoverySource) func(*testing.T, *sql.DB, bool) {
	t.Helper()
	ctx := src.ctx
	if _, err := src.db.ExecContext(ctx, `UPDATE outbox_events SET created_at=now()-interval '2 days'
 WHERE operation_id=$1 AND event_type='machine.runtime_observed'`, src.operation); err != nil {
		t.Fatal(err)
	}
	if n, err := (operations.Store{DB: src.db}).PruneRuntimeEvents(ctx, time.Hour, 2); err != nil || n != 1 {
		t.Fatal("pruning source runtime events", n, err)
	}
	history := func(t *testing.T, db *sql.DB) string {
		t.Helper()
		var rows string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(jsonb_build_array(report,receipt) ORDER BY applied_revision)
  FROM machine_runtime_observations WHERE operation_id=$1),
 (SELECT jsonb_agg(jsonb_build_array(id,event_type,operation_revision,payload) ORDER BY id)
  FROM outbox_events WHERE operation_id=$1))::text
 FROM machines WHERE operation_id=$1 AND observed_revision=2 AND observed_state='stopped'
 AND (SELECT array_agg(operation_revision) FROM outbox_events
      WHERE operation_id=$1 AND event_type='machine.runtime_observed')=ARRAY[2]::bigint[]`, src.operation).Scan(&rows); err != nil {
			t.Fatal("expected stopped machine and only the latest runtime event", err)
		}
		return rows
	}
	want := history(t, src.db)
	var reports [2]RuntimeObservation
	var receipts [2]ObservationReceipt
	for i, state := range []string{"running", "stopped"} {
		var report, receipt []byte
		if err := src.db.QueryRowContext(ctx, `SELECT report,receipt FROM machine_runtime_observations
 WHERE operation_id=$1 AND applied_revision=$2`, src.operation, i+1).Scan(&report, &receipt); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(report, &reports[i]); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(receipt, &receipts[i]); err != nil || !receipts[i].Applied || receipts[i].ObservedState != state {
			t.Fatal("source receipt", state, err)
		}
	}
	return func(t *testing.T, db *sql.DB, fenced bool) {
		t.Helper()
		if history(t, db) != want {
			t.Fatal("restore changed runtime history")
		}
		store := NewStore(db)
		for i, report := range reports {
			got, replay, err := store.ObserveRuntime(ctx, src.cert, report)
			if fenced {
				if !errors.Is(err, ErrUnauthorized) || replay || got != (ObservationReceipt{}) {
					t.Fatal("fenced report", i, replay, err)
				}
				continue
			}
			if err != nil || !replay || got != receipts[i] {
				t.Fatal("takeover receipt", i, replay, err)
			}
			report.ObservedAt = report.ObservedAt.Add(time.Millisecond)
			if got, replay, err := store.ObserveRuntime(ctx, src.cert, report); !errors.Is(err, ErrConflict) || replay || got != (ObservationReceipt{}) {
				t.Fatal("altered report", i, replay, err)
			}
		}
		if history(t, db) != want {
			t.Fatal("replay changed runtime history")
		}
	}
}

// TestControlPlaneDisasterRecovery takes a consistent backup with a wrapped
// key export, then exercises refusals and fenced and takeover restores into
// separate fresh databases.
func TestControlPlaneDisasterRecovery(t *testing.T) {
	pgBin, restoreURL := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN"), os.Getenv("SHAPEBOX_TEST_RESTORE_DATABASE_URL")
	if pgBin == "" || restoreURL == "" {
		t.Skip("PostgreSQL client tools and a separate restore server are required")
	}
	src := seedRecoverySource(t, recoveryDir(t))
	db, ctx, schema, srcCfg, caCert, backend, mem, pubBackend := src.db, src.ctx, src.schema, src.cfg, src.caCert, src.backend, src.mem, src.pubBackend
	var err error
	anchor := seedCompactedRecoveryAnchor(t, ctx, db)
	checkReports := pruneRecoveryReports(t, src)

	// A backup can carry a heartbeat ahead of the takeover server's clock.
	// Keep the enrolled node and its existing qualification otherwise intact.
	var future time.Time
	var sequence int64
	var generation string
	if err := db.QueryRowContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '1 hour'
 WHERE id=$1 RETURNING last_heartbeat_at,last_sequence,reported_generation`, anchor.node).Scan(&future, &sequence, &generation); err != nil {
		t.Fatal(err)
	}

	out := recoveryDir(t)
	// OPS-15: a key-less installation's backup could never be restored, so it
	// is refused before any output exists.
	keyless := srcCfg
	keyless.NodeCACertFile, keyless.NodeCAKeyFile, keyless.ExecutionSigningKeyFile = "", "", ""
	if _, err = cprecovery.Backup(ctx, cprecovery.BackupOptions{Config: keyless, Output: filepath.Join(out, "keyless"), PostgresBin: pgBin}); !errors.Is(err, cprecovery.ErrRefused) || !strings.Contains(err.Error(), "no authority keys") {
		t.Fatal("key-less backup not refused", err)
	}
	if _, statErr := os.Lstat(filepath.Join(out, "keyless")); !os.IsNotExist(statErr) {
		t.Fatal("refused key-less backup left output", statErr)
	}
	srcExecKey, _ := os.ReadFile(srcCfg.ExecutionSigningKeyFile)
	srcSigner, err := executiongrant.NewSigner(srcExecKey)
	if err != nil {
		t.Fatal(err)
	}
	checkGrant := sourceGrantCheck(t, srcSigner, anchor.node, generation, src.operation)
	manifest, err := cprecovery.Backup(ctx, cprecovery.BackupOptions{Config: srcCfg, Output: filepath.Join(out, "backup"), PostgresBin: pgBin, Timeout: 5 * time.Minute})
	if err != nil {
		t.Fatal("backup", err)
	}
	if !strings.HasPrefix(manifest.PgDump, "pg_dump (PostgreSQL) ") {
		t.Fatal("manifest does not record the pg_dump version", manifest.PgDump)
	}
	if manifest.Artifacts.References != 1 || manifest.Inventory.Tables < 70 || manifest.Migrations.Version != migrations.Version || manifest.Keys.NodeCACertSHA256 == "" {
		t.Fatal("backup manifest", manifest.Artifacts, manifest.Inventory, manifest.Migrations.Version)
	}
	t.Logf("backup stages %+v rows=%d", manifest.Stages, manifest.Inventory.Rows)
	backupDir := filepath.Join(out, "backup")
	if _, err = cprecovery.Backup(ctx, cprecovery.BackupOptions{Config: srcCfg, Output: backupDir, PostgresBin: pgBin}); err == nil {
		t.Fatal("backup directory reused")
	}
	keyDir := recoveryDir(t)
	wrap, bundle := filepath.Join(keyDir, "wrapping.key"), filepath.Join(keyDir, "keys.bundle")
	if err = cprecovery.GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	if _, err = cprecovery.ExportKeys(srcCfg, wrap, bundle); err != nil {
		t.Fatal(err)
	}
	backends := map[cprecovery.BackendKey]snapshotpublication.Backend{{ID: pubBackend.ID, ConfigSHA256: pubBackend.ConfigSHA256}: backend}

	adminCfg, err := pgx.ParseConfig(restoreURL)
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*adminCfg)
	t.Cleanup(func() { admin.Close() })
	// OPS-05 K1: a fenced restore takes no key bundle; it makes fresh keys.
	opts := func(target freshTarget) cprecovery.RestoreOptions {
		return cprecovery.RestoreOptions{Backup: backupDir, TargetConfigPath: target.configPath, PostgresBin: pgBin, Mode: cprecovery.ModeFenced, SourceExecutionKey: cprecovery.SourceExecutionKeyRetained, Backends: backends, Timeout: 5 * time.Minute}
	}
	verified, err := cprecovery.VerifyBackup(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(verified.Artifacts.References) != 1 {
		t.Fatal("missing publication reference")
	}
	ref := verified.Artifacts.References[0]
	checkRecoveryPublication(t, ctx, db, ref)
	attest := filepath.Join(recoveryDir(t), "attestation.json")
	rawAttest, _ := json.Marshal(cprecovery.Attestation{Version: 1, BackupManifestSHA256: verified.ManifestSHA256, OriginalOrigin: srcCfg.ExternalOrigin, OriginalFencedBy: "integration test: source database role closed to writers", OriginalFencedAt: time.Now().UTC(), NoWritesAfterBackup: true})
	writePrivate(t, attest, rawAttest)
	takeover := func(target freshTarget) cprecovery.RestoreOptions {
		o := opts(target)
		o.Mode, o.KeyBundle, o.WrappingKey, o.AttestationPath, o.SourceExecutionKey = cprecovery.ModeTakeover, bundle, wrap, attest, ""
		return o
	}
	srcCAKey, _ := os.ReadFile(srcCfg.NodeCAKeyFile)
	if id, err := cprecovery.VerifyKeyBundle(backupDir, bundle, wrap); err != nil || id != manifest.Keys {
		t.Fatal("key bundle does not verify in custody", err)
	}

	t.Run("refusals leave the target untouched", func(t *testing.T) {
		target := newTarget(t, admin, restoreURL, schema, "https://restored.dr.test")
		tdb := openTarget(t, target.dsn)
		cases := map[string]func(*cprecovery.RestoreOptions){
			"fenced with the source key bundle": func(o *cprecovery.RestoreOptions) { o.KeyBundle, o.WrappingKey = bundle, wrap },
			"fenced with only a wrapping key":   func(o *cprecovery.RestoreOptions) { o.WrappingKey = wrap },
			"unknown source key disposition":    func(o *cprecovery.RestoreOptions) { o.SourceExecutionKey = "kept" },
			"fenced without a disposition":      func(o *cprecovery.RestoreOptions) { o.SourceExecutionKey = "" },
			"missing artifact backend":          func(o *cprecovery.RestoreOptions) { o.Backends = nil },
			"missing chunk": func(o *cprecovery.RestoreOptions) {
				damaged := &recoveryMemoryBackend{objects: map[string][]byte{}}
				skipped := false
				for k, v := range mem.objects {
					if strings.Contains(k, "/chunks/") && !skipped {
						skipped = true
						continue
					}
					damaged.objects[k] = v
				}
				o.Backends = map[cprecovery.BackendKey]snapshotpublication.Backend{{ID: pubBackend.ID, ConfigSHA256: pubBackend.ConfigSHA256}: damaged}
			},
			"takeover with keys of another installation": func(o *cprecovery.RestoreOptions) {
				*o = takeover(target)
				other := recoveryDir(t)
				otherCfg := srcCfg
				otherCfg.NodeCACertFile, otherCfg.NodeCAKeyFile, otherCfg.ExecutionSigningKeyFile = filepath.Join(other, "ca.crt"), filepath.Join(other, "ca.key"), filepath.Join(other, "exec.key")
				cc, ck, _ := nodepki.GenerateCA()
				sk, _ := executiongrant.GenerateKey()
				writePrivate(t, otherCfg.NodeCACertFile, cc)
				writePrivate(t, otherCfg.NodeCAKeyFile, ck)
				writePrivate(t, otherCfg.ExecutionSigningKeyFile, sk)
				o.KeyBundle = filepath.Join(other, "bundle")
				if _, err := cprecovery.ExportKeys(otherCfg, wrap, o.KeyBundle); err != nil {
					t.Fatal(err)
				}
			},
			"takeover with a missing key bundle": func(o *cprecovery.RestoreOptions) {
				*o = takeover(target)
				o.KeyBundle = filepath.Join(keyDir, "absent")
			},
			"takeover without a key bundle": func(o *cprecovery.RestoreOptions) { *o = takeover(target); o.KeyBundle = "" },
			"takeover with a disposition": func(o *cprecovery.RestoreOptions) {
				*o = takeover(target)
				o.SourceExecutionKey = cprecovery.SourceExecutionKeyCompromised
			},
			"takeover without evidence": func(o *cprecovery.RestoreOptions) { *o = takeover(target); o.AttestationPath = "" },
		}
		for name, edit := range cases {
			o := opts(target)
			edit(&o)
			if _, err := cprecovery.Restore(ctx, o); err == nil || !errors.Is(err, cprecovery.ErrRefused) {
				t.Fatal(name, "accepted", err)
			}
			if schemaExists(t, tdb, schema) {
				t.Fatal(name, "modified the target")
			}
			for _, p := range []string{target.cfg.RecoveryReceiptFile, target.cfg.NodeCACertFile, target.cfg.NodeCAKeyFile, target.cfg.ExecutionSigningKeyFile} {
				if _, err := os.Lstat(p); err == nil {
					t.Fatal(name, "wrote target files")
				}
			}
		}
		// pg_restore of another major than the target server is refused
		// before pg_restore runs (#710 review: 17 into 16 fails part-way).
		var server int
		if err := tdb.QueryRow(`SELECT current_setting('server_version_num')::int/10000`).Scan(&server); err != nil {
			t.Fatal(err)
		}
		o := opts(target)
		o.PostgresBin = otherMajorTools(t, server+1)
		_, err := cprecovery.Restore(ctx, o)
		var mismatch *cprecovery.VersionMismatchError
		if !errors.As(err, &mismatch) || !errors.Is(err, cprecovery.ErrRefused) || mismatch.Stage != "target_preflight" || mismatch.ToolMajor != server+1 || mismatch.AgainstMajor != server ||
			!strings.Contains(err.Error(), fmt.Sprintf("use PostgreSQL %d client tools", server)) {
			t.Fatal("other-major pg_restore not refused", err)
		}
		if schemaExists(t, tdb, schema) {
			t.Fatal("other-major pg_restore modified the target")
		}
		if _, err := os.Lstat(target.cfg.RecoveryReceiptFile); err == nil {
			t.Fatal("other-major refusal wrote a receipt")
		}
		if _, err := tdb.Exec(`CREATE SCHEMA ` + pgx.Identifier{schema}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		if _, err := cprecovery.Restore(ctx, opts(target)); err == nil || !strings.Contains(err.Error(), "fresh installation") {
			t.Fatal("non-fresh target accepted", err)
		}
	})

	// Both failures happen after the real pg_restore has committed. Takeover
	// normally retains node identities, so it must run the full failure fence
	// even if the last step (publishing the receipt) is what failed.
	t.Run("interrupted restore requires a fresh target", func(t *testing.T) {
		for _, stage := range []string{"pg_restore", "receipt"} {
			t.Run(stage, func(t *testing.T) {
				target := newTarget(t, admin, restoreURL, schema, srcCfg.ExternalOrigin)
				o := takeover(target)
				o.PostgresBin = interruptedRestoreTools(t, pgBin, stage, target.cfg.RecoveryReceiptFile)
				r, err := cprecovery.Restore(ctx, o)
				if !errors.Is(err, cprecovery.ErrRefused) || r.Completed || r.FailedStage != stage || r.Fencing == nil || r.Fencing.RevokedNodes < 1 || r.Fencing.RetiredCertificates < 1 {
					t.Fatalf("interrupted restore: err=%v completed=%t stage=%q fence=%+v", err, r.Completed, r.FailedStage, r.Fencing)
				}
				tdb := openTarget(t, target.dsn)
				var active int
				if err := tdb.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM nodes WHERE state<>'Revoked')+
 (SELECT count(*) FROM node_certificates WHERE status<>'retired')+
 (SELECT count(*) FROM auth_sessions WHERE revoked_at IS NULL)`).Scan(&active); err != nil || active != 0 {
					t.Fatal("interrupted restore left active identities", active, err)
				}
				if _, err := cprecovery.LoadReceipt(target.cfg.RecoveryReceiptFile); err == nil {
					t.Fatal("interrupted restore allowed startup")
				}
				raw, err := os.ReadFile(target.cfg.RecoveryReceiptFile)
				if err != nil {
					t.Fatal(err)
				}
				if stage == "pg_restore" {
					var refusal cprecovery.Receipt
					if json.Unmarshal(raw, &refusal) != nil || refusal.Completed || refusal.FailedStage != stage {
						t.Fatal("missing refusal receipt after lost completion")
					}
					for _, path := range []string{target.cfg.NodeCACertFile, target.cfg.NodeCAKeyFile, target.cfg.ExecutionSigningKeyFile} {
						if _, err := os.Lstat(path); !os.IsNotExist(err) {
							t.Fatal("installed key before verification", err)
						}
					}
				} else if string(raw) != "occupied" {
					t.Fatal("overwrote the occupied receipt path")
				}
				if _, err := cprecovery.Restore(ctx, takeover(target)); !errors.Is(err, cprecovery.ErrRefused) {
					t.Fatal("accepted retry in the interrupted installation", err)
				}
			})
		}
		fresh := newTarget(t, admin, restoreURL, schema, "https://retry.dr.test")
		r, err := cprecovery.Restore(ctx, opts(fresh))
		if err != nil || !r.Completed || r.BackupManifestSHA256 != verified.ManifestSHA256 {
			t.Fatal("fresh fenced retry", err)
		}
		tdb := openTarget(t, fresh.dsn)
		loaded, err := cprecovery.LoadReceipt(fresh.cfg.RecoveryReceiptFile)
		if err != nil || loaded.CheckConfig(fresh.cfg) != nil || loaded.CheckDatabase(ctx, tdb) != nil {
			t.Fatal("fresh retry failed startup checks", err)
		}
		checkRecoveryPublication(t, ctx, tdb, ref)
	})

	t.Run("fenced restore", func(t *testing.T) {
		target := newTarget(t, admin, restoreURL, schema, "https://restored.dr.test")
		receipt, err := cprecovery.Restore(ctx, opts(target))
		if err != nil {
			t.Fatal("restore", err)
		}
		t.Logf("restore stages %+v total=%dms fencing=%+v", receipt.Stages, receipt.TotalMillis, *receipt.Fencing)
		if !receipt.Completed || receipt.Artifacts.Verified != 1 || receipt.Fencing.RevokedNodes < 1 || receipt.Fencing.RetiredCertificates < 1 || receipt.Fencing.RevokedSessions < 1 || receipt.Fencing.ExpiredBootstrap != 1 {
			t.Fatal("receipt", receipt)
		}
		tdb := openTarget(t, target.dsn)
		anchor.check(t, ctx, tdb)
		t.Run("pruned runtime replay", func(t *testing.T) { checkReports(t, tdb, true) })
		checkRecoveryPublication(t, ctx, tdb, ref)
		var active, sessions, bootstrap int
		if err = tdb.QueryRow(`SELECT (SELECT count(*) FROM nodes WHERE state<>'Revoked')+(SELECT count(*) FROM node_certificates WHERE status<>'retired'),(SELECT count(*) FROM auth_sessions WHERE revoked_at IS NULL),(SELECT count(*) FROM auth_bootstrap WHERE consumed_at IS NULL AND expires_at>clock_timestamp())`).Scan(&active, &sessions, &bootstrap); err != nil || active != 0 || sessions != 0 || bootstrap != 0 {
			t.Fatal("fencing incomplete", active, sessions, bootstrap, err)
		}
		var srcActive int
		if err = db.QueryRow(`SELECT count(*) FROM nodes WHERE state<>'Revoked'`).Scan(&srcActive); err != nil || srcActive < 1 {
			t.Fatal("restore changed the original", err)
		}
		for _, p := range []string{target.cfg.NodeCAKeyFile, target.cfg.ExecutionSigningKeyFile, target.cfg.RecoveryReceiptFile} {
			st, err := os.Stat(p)
			if err != nil || st.Mode().Perm() != 0o600 {
				t.Fatal("installed file not private", p, err)
			}
		}
		loaded, err := cprecovery.LoadReceipt(target.cfg.RecoveryReceiptFile)
		if err != nil || loaded.CheckConfig(target.cfg) != nil || loaded.CheckDatabase(ctx, tdb) != nil {
			t.Fatal("startup gate refused a complete restore", err)
		}
		installedCA, _ := os.ReadFile(target.cfg.NodeCACertFile)
		installedSigner, err := executiongrant.LoadSigner(target.cfg.ExecutionSigningKeyFile)
		if err != nil || loaded.CheckKeys(installedCA, installedSigner.PublicKey()) != nil {
			t.Fatal("installed keys", err)
		}
		// OPS-05 K1: the target's authority is its own. Its CA and execution
		// key differ from the source's, the receipt keeps the source identity as
		// history, and no source private key material reaches the target.
		installedCAKey, _ := os.ReadFile(target.cfg.NodeCAKeyFile)
		if bytes.Equal(installedCA, caCert) || bytes.Equal(installedCAKey, srcCAKey) || installedSigner.PublicKey() == srcSigner.PublicKey() {
			t.Fatal("fenced restore installed the source authority keys")
		}
		// The source CA's key identity travels from the manifest into the
		// receipt, so the gate also refuses a CA re-signed with that key.
		if loaded.SourceKeys == nil || *loaded.SourceKeys != manifest.Keys || manifest.Keys.NodeCASPKISHA256 == "" || loaded.Keys.NodeCASPKISHA256 == "" || loaded.Keys.NodeCASPKISHA256 == manifest.Keys.NodeCASPKISHA256 || loaded.Keys == manifest.Keys || loaded.Keys.NodeCACertSHA256 == manifest.Keys.NodeCACertSHA256 || loaded.Keys.ExecutionSigningPublicKey == manifest.Keys.ExecutionSigningPublicKey || loaded.SourceExecutionKey != cprecovery.SourceExecutionKeyRetained {
			t.Fatal("receipt key history", loaded.Keys, loaded.SourceKeys, loaded.SourceExecutionKey)
		}
		assertNoKeyMaterial(t, target.dir, srcCAKey, srcExecKey)
		// The startup gate refuses the source keys, alone or mixed in.
		if loaded.CheckKeys(caCert, srcSigner.PublicKey()) == nil || loaded.CheckKeys(caCert, installedSigner.PublicKey()) == nil || loaded.CheckKeys(installedCA, srcSigner.PublicKey()) == nil {
			t.Fatal("startup gate accepted the source keys")
		}
		// The source execution key is verification-only history, so retained
		// records signed by it still verify for inspection and cleanup.
		retired, err := loaded.ExecutionRetiredKeys(target.cfg.ExecutionRetiredPublicKeys)
		if err != nil || !reflect.DeepEqual(retired, []string{srcSigner.PublicKey()}) {
			t.Fatal("restored retired keys", retired, err)
		}
		checkGrant(t, tdb, installedSigner, retired, false, true)
		if _, err = cprecovery.Restore(ctx, opts(target)); err == nil {
			t.Fatal("second restore into the same installation accepted")
		}
		impersonating := target.cfg
		impersonating.ExternalOrigin = srcCfg.ExternalOrigin
		if loaded.CheckConfig(impersonating) == nil {
			t.Fatal("fenced installation may serve the original origin")
		}
	})

	t.Run("restore reconciles artifact list with restored publications", func(t *testing.T) {
		target := newTarget(t, admin, restoreURL, schema, "https://restored.dr.test")
		// Each copy passes file verification but disagrees with the database.
		checkMismatch := func(name string, mutate func(*cprecovery.ArtifactSet)) string {
			t.Helper()
			dir := recoveryDir(t)
			for _, name := range []string{"metadata.dump", "inventory.json"} {
				raw, err := os.ReadFile(filepath.Join(backupDir, name))
				if err != nil {
					t.Fatal(err)
				}
				writePrivate(t, filepath.Join(dir, name), raw)
			}
			altered, err := cprecovery.VerifyBackup(backupDir)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&altered.Artifacts)
			altered.Manifest.Artifacts.References = len(altered.Artifacts.References)
			altered.Manifest.Artifacts.Excluded = altered.Artifacts.Excluded
			raw, err := json.Marshal(altered.Artifacts)
			if err != nil {
				t.Fatal(err)
			}
			writePrivate(t, filepath.Join(dir, "artifacts.json"), raw)
			altered.Manifest.Files["artifacts.json"] = cprecovery.FileDigest{SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Bytes: int64(len(raw))}
			raw, err = json.Marshal(altered.Manifest)
			if err != nil {
				t.Fatal(err)
			}
			writePrivate(t, filepath.Join(dir, "manifest.json"), raw)
			if _, err := cprecovery.VerifyBackup(dir); err != nil {
				t.Fatal("file verification", err)
			}
			check, err := cprecovery.VerifyRestore(ctx, cprecovery.RestoreCheckOptions{Backup: dir, DatabaseURLFile: target.cfg.DatabaseURLFile, PostgresBin: pgBin})
			if !errors.Is(err, cprecovery.ErrRefused) || !check.Dropped || !strings.Contains(err.Error(), "artifact") {
				t.Errorf("%s: scratch restore missed publication mismatch or cleanup: %v, dropped=%t", name, err, check.Dropped)
			}
			return dir
		}
		checkMismatch("changed backend", func(a *cprecovery.ArtifactSet) {
			a.References[0].BackendConfigSHA256 = strings.Repeat("b", 64)
		})
		checkMismatch("extra publication", func(a *cprecovery.ArtifactSet) {
			extra := a.References[0]
			extra.PublicationID = strings.Repeat("e", 32)
			a.References = append(a.References, extra)
		})
		checkMismatch("excluded count", func(a *cprecovery.ArtifactSet) {
			a.Excluded["tombstoned"]++
		})
		dir := checkMismatch("omitted publication", func(a *cprecovery.ArtifactSet) {
			a.References = []cprecovery.ArtifactReference{}
		})
		o := opts(target)
		o.Backup = dir
		receipt, err := cprecovery.Restore(ctx, o)
		if !errors.Is(err, cprecovery.ErrRefused) || receipt.Completed || receipt.FailedStage != "verify_and_fence" || receipt.Fencing == nil || receipt.Fencing.RevokedNodes < 1 {
			t.Fatalf("restore missed publication mismatch or fencing: %v, stage=%q", err, receipt.FailedStage)
		}
		if _, err = cprecovery.LoadReceipt(target.cfg.RecoveryReceiptFile); err == nil {
			t.Fatal("publication mismatch left a startable receipt")
		}
		for _, path := range []string{target.cfg.NodeCAKeyFile, target.cfg.NodeCACertFile, target.cfg.ExecutionSigningKeyFile} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("publication mismatch left installed keys", err)
			}
		}
	})

	t.Run("post-restore mismatch fences and blocks startup", func(t *testing.T) {
		target := newTarget(t, admin, restoreURL, schema, "https://restored.dr.test")
		tdb := openTarget(t, target.dsn)
		// A target-side event trigger alters the restored projects table, so the
		// restored catalog cannot match the backup inventory.
		for _, q := range []string{`CREATE FUNCTION public.dr_drift() RETURNS event_trigger LANGUAGE plpgsql AS $$ DECLARE r record; BEGIN FOR r IN SELECT * FROM pg_event_trigger_ddl_commands() WHERE command_tag='CREATE TABLE' AND object_identity LIKE '%.projects' LOOP EXECUTE 'ALTER TABLE '||r.object_identity||' ADD COLUMN drift integer'; END LOOP; END $$`,
			`CREATE EVENT TRIGGER dr_drift ON ddl_command_end WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION public.dr_drift()`} {
			if _, err := tdb.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		receipt, err := cprecovery.Restore(ctx, opts(target))
		if err == nil || receipt.Completed || receipt.FailedStage != "verify_and_fence" || receipt.Fencing == nil || receipt.Fencing.RevokedNodes < 1 {
			t.Fatal("mismatched restore accepted or left unfenced", err, receipt.FailedStage)
		}
		if _, err = cprecovery.LoadReceipt(target.cfg.RecoveryReceiptFile); err == nil {
			t.Fatal("startup gate accepted a failed restore receipt")
		}
		var active int
		if err = tdb.QueryRow(`SELECT count(*) FROM nodes WHERE state<>'Revoked'`).Scan(&active); err != nil || active != 0 {
			t.Fatal("failed restore left node identities active", active, err)
		}
		if _, err = os.Lstat(target.cfg.NodeCAKeyFile); err == nil {
			t.Fatal("keys installed after failed verification")
		}
	})

	t.Run("fenced restore after a key compromise", func(t *testing.T) {
		target := newTarget(t, admin, restoreURL, schema, "https://restored.dr.test")
		// A target configuration that lists the compromised key is refused
		// before the target is touched.
		listing := target.cfg
		listing.ExecutionRetiredPublicKeys = []string{srcSigner.PublicKey()}
		o := opts(target)
		o.SourceExecutionKey = cprecovery.SourceExecutionKeyCompromised
		o.TargetConfigPath = writeServerConfig(t, recoveryDir(t), listing)
		if _, err := cprecovery.Restore(ctx, o); !errors.Is(err, cprecovery.ErrRefused) || !strings.Contains(err.Error(), "compromised source execution key") {
			t.Fatal("target listing the compromised key accepted", err)
		}
		tdb := openTarget(t, target.dsn)
		if schemaExists(t, tdb, schema) {
			t.Fatal("refusal modified the target")
		}
		o.TargetConfigPath = target.configPath
		receipt, err := cprecovery.Restore(ctx, o)
		if err != nil || receipt.SourceExecutionKey != cprecovery.SourceExecutionKeyCompromised {
			t.Fatal("compromise restore", err)
		}
		loaded, err := cprecovery.LoadReceipt(target.cfg.RecoveryReceiptFile)
		if err != nil {
			t.Fatal(err)
		}
		installedSigner, err := executiongrant.LoadSigner(target.cfg.ExecutionSigningKeyFile)
		if err != nil || installedSigner.PublicKey() == srcSigner.PublicKey() {
			t.Fatal("compromise restore kept the source execution key", err)
		}
		assertNoKeyMaterial(t, target.dir, srcCAKey, srcExecKey)
		retired, err := loaded.ExecutionRetiredKeys(target.cfg.ExecutionRetiredPublicKeys)
		if err != nil || len(retired) != 0 {
			t.Fatal("compromised source key listed as retired", retired, err)
		}
		if _, err = loaded.ExecutionRetiredKeys([]string{srcSigner.PublicKey()}); err == nil {
			t.Fatal("startup accepts the compromised source key as a retired key")
		}
		checkRecoveryPublication(t, ctx, tdb, ref)
		checkGrant(t, tdb, installedSigner, retired, false, false)
	})

	t.Run("takeover keeps node identities", func(t *testing.T) {
		target := newTarget(t, admin, restoreURL, schema, srcCfg.ExternalOrigin)
		receipt, err := cprecovery.Restore(ctx, takeover(target))
		if err != nil || receipt.Fencing.RevokedNodes != 0 || receipt.Fencing.RevokedSessions < 1 || receipt.AttestationSHA256 == "" {
			t.Fatal("takeover", err)
		}
		// Takeover is unchanged by OPS-05 K1: it installs the source keys, its
		// receipt is v1 with no source history, and the retired keys are as
		// configured.
		installedCA, _ := os.ReadFile(target.cfg.NodeCACertFile)
		installedSigner, err := executiongrant.LoadSigner(target.cfg.ExecutionSigningKeyFile)
		if err != nil || !bytes.Equal(installedCA, caCert) || installedSigner.PublicKey() != srcSigner.PublicKey() || receipt.Keys != manifest.Keys || receipt.SourceKeys != nil || receipt.SourceExecutionKey != "" || receipt.Format != "agents-cloud-control-plane-restore-receipt-v1" {
			t.Fatal("takeover keys changed", err)
		}
		loaded, err := cprecovery.LoadReceipt(target.cfg.RecoveryReceiptFile)
		if err != nil || loaded.CheckKeys(installedCA, installedSigner.PublicKey()) != nil {
			t.Fatal("takeover startup gate", err)
		}
		if retired, err := loaded.ExecutionRetiredKeys(nil); err != nil || len(retired) != 0 {
			t.Fatal("takeover retired keys changed", retired, err)
		}
		var active int
		tdb := openTarget(t, target.dsn)
		checkGrant(t, tdb, installedSigner, nil, true, true)
		if err = tdb.QueryRow(`SELECT count(*) FROM nodes WHERE state<>'Revoked'`).Scan(&active); err != nil || active < 1 {
			t.Fatal("takeover revoked node identities", err)
		}
		anchor.check(t, ctx, tdb)
		t.Run("pruned runtime replay", func(t *testing.T) { checkReports(t, tdb, false) })
		checkRecoveryPublication(t, ctx, tdb, ref)
		t.Run("future heartbeat", func(t *testing.T) {
			// Historical replay must not make the node eligible for new work.
			// A terminal machine observation remains current despite clock skew.
			checkSkew := func() {
				t.Helper()
				var ok bool
				err := tdb.QueryRowContext(ctx, `SELECT v.last_heartbeat_at=$1 AND v.last_heartbeat_at>clock_timestamp()
 AND v.last_sequence=$2 AND v.state='Validating' AND NOT v.linux_smoke_current
 AND v.artifact_policy_approved AND v.readiness_scope=''
 AND m.observed_state='stopped' AND m.runtime_current
 FROM node_inventory v JOIN machine_runtime_inventory m ON m.node_id=v.id
 WHERE v.id=$3 AND m.operation_id=$4`, future, sequence, anchor.node, src.operation).Scan(&ok)
				if err != nil || !ok {
					t.Fatal("unexpected takeover inventory before fresh heartbeat", err)
				}
			}
			checkSkew()
			nodes := enrollment.NewStore(tdb, nil)
			caps, err := json.Marshal(map[string]string{"host_generation_sha256": generation})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := nodes.Heartbeat(ctx, src.cert, sequence, caps); !errors.Is(err, enrollment.ErrStaleSequence) {
				t.Fatal("replayed source heartbeat", err)
			}
			checkSkew()
			node, err := nodes.Heartbeat(ctx, src.cert, sequence+1, caps)
			if err != nil || node.ID != anchor.node || node.Sequence != sequence+1 || node.LastHeartbeat == nil ||
				!node.LastHeartbeat.Before(future) || node.State != "Ready" || !node.LinuxSmokeCurrent || node.ReadinessScope != "linux_microvm" {
				t.Fatal("fresh heartbeat did not restore readiness", err)
			}
		})
	})
}

// Database inventory equality alone does not exercise tenant authorization
// or the product's typed readers. Use the same backup reference before and
// after fencing, including when the original node can no longer authenticate.
func checkRecoveryPublication(t *testing.T, ctx context.Context, db *sql.DB, ref cprecovery.ArtifactReference) {
	t.Helper()
	s := NewStore(db)
	p, err := s.GetPublication(ctx, "operator", "project", ref.PublicationID)
	if err != nil || p.ID != ref.PublicationID || p.ProjectID != ref.ProjectID || p.SnapshotID != ref.SnapshotID || p.Source != ref.Source ||
		p.State != "verified" || p.State != ref.State || p.Backend.ID != ref.BackendID ||
		p.Backend.ConfigSHA256 != ref.BackendConfigSHA256 || p.Backend.Scope != ref.BackendScope {
		t.Fatal("publication differs from the verified backup reference", err)
	}
	snap, err := s.GetSnapshot(ctx, "operator", "project", ref.SnapshotID)
	if err != nil || snap.ID != ref.SnapshotID || snap.ProjectID != ref.ProjectID || snap.State != "ready" || snap.NodeID != p.NodeID || snap.Manifest == nil ||
		snap.ManifestSHA256 != ref.Source.SourceManifestSHA256 ||
		snap.Manifest.Root.Bytes != ref.Source.Root.Bytes || snap.Manifest.Root.SHA256 != ref.Source.Root.SHA256 ||
		snap.Manifest.Data.Bytes != ref.Source.Data.Bytes || snap.Manifest.Data.SHA256 != ref.Source.Data.SHA256 {
		t.Fatal("snapshot source or disk identity changed", err)
	}
	// A successful empty list proves the second project's owner still has
	// access there. Also try the original project and a known viewer.
	if pubs, err := s.ListPublications(ctx, "foreign", "foreign-project"); err != nil || len(pubs) != 0 {
		t.Fatal("foreign project publication visibility changed", err)
	}
	if snaps, err := s.ListSnapshots(ctx, "foreign", "foreign-project"); err != nil || len(snaps) != 0 {
		t.Fatal("foreign project snapshot visibility changed", err)
	}
	for _, tc := range []struct{ actor, project string }{{"foreign", "foreign-project"}, {"foreign", "project"}, {"viewer", "project"}} {
		if got, err := s.GetPublication(ctx, tc.actor, tc.project, p.ID); !errors.Is(err, ErrUnauthorized) || !reflect.DeepEqual(got, SnapshotPublication{}) {
			t.Fatalf("publication exposed to %s in %s, error %v", tc.actor, tc.project, err)
		}
		if got, err := s.GetSnapshot(ctx, tc.actor, tc.project, snap.ID); !errors.Is(err, ErrUnauthorized) || !reflect.DeepEqual(got, Snapshot{}) {
			t.Fatalf("snapshot exposed to %s in %s, error %v", tc.actor, tc.project, err)
		}
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	command, err := loadPublicationCommand(ctx, tx, p)
	if err != nil {
		t.Fatal("retained publication command", err)
	}
	completion, err := loadPublicationCompletion(ctx, tx, p, command, false)
	if err != nil || completion.Decision.ManifestSHA256 != ref.ManifestSHA256 {
		t.Fatal("retained publication decision differs from the verified manifest", err)
	}
}

// Sign one synthetic command before backup. Replay verification at fixed
// instants so restore duration cannot mask a signer policy regression.
func sourceGrantCheck(t *testing.T, source *executiongrant.Signer, node, generation, operation string) func(*testing.T, *sql.DB, *executiongrant.Signer, []string, bool, bool) {
	t.Helper()
	hash := strings.Repeat("a", 64)
	g, err := source.Sign(hash, node, generation, operation, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return func(t *testing.T, db *sql.DB, active *executiongrant.Signer, retired []string, wantActive, wantTrusted bool) {
		t.Helper()
		store, err := NewStoreWithExecutionKeys(db, active, retired)
		if err != nil {
			t.Fatal(err)
		}
		for _, at := range []time.Time{g.Payload.IssuedAt, g.Payload.ExpiresAt.Add(-time.Nanosecond), g.Payload.ExpiresAt} {
			verify := func(key string) bool {
				return executiongrant.VerifyFor(key, g, hash, node, generation, operation, at) == nil
			}
			live := at.Before(g.Payload.ExpiresAt)
			if verify(active.PublicKey()) != (live && wantActive) || store.verifyRetainedGrant(verify) != (live && wantTrusted) {
				t.Fatalf("unexpected source grant acceptance at %v from issuance", at.Sub(g.Payload.IssuedAt))
			}
		}
	}
}

// assertNoKeyMaterial scans every file under root for each private key: its
// PEM text, every base64 body line, its DER bytes, and for Ed25519 keys the
// raw seed in binary, hex and base64. It fails if any is found.
func assertNoKeyMaterial(t *testing.T, root string, keys ...[]byte) {
	t.Helper()
	var needles [][]byte
	for _, k := range keys {
		block, _ := pem.Decode(k)
		if block == nil {
			t.Fatal("scan input is not PEM")
		}
		needles = append(needles, bytes.TrimSpace(k), block.Bytes)
		for _, line := range strings.Split(string(k), "\n") {
			if len(line) >= 16 && !strings.HasPrefix(line, "-----") {
				needles = append(needles, []byte(line))
			}
		}
		if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if ed, ok := parsed.(ed25519.PrivateKey); ok {
				seed := ed.Seed()
				needles = append(needles, seed, []byte(hex.EncodeToString(seed)), []byte(base64.StdEncoding.EncodeToString(seed)), []byte(base64.RawURLEncoding.EncodeToString(seed)))
			}
		}
	}
	scanned := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		for _, n := range needles {
			if bytes.Contains(raw, n) {
				t.Fatalf("source private key material found in %s", filepath.Base(path))
			}
		}
		return nil
	})
	if err != nil || scanned < 4 {
		t.Fatal("target scan incomplete", scanned, err)
	}
}

func selfSignedTLS(t *testing.T, host string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
}

// TestControlPlaneDisasterRecoveryDrillSeed is the source half of the local
// measured drill (scripts/lab/control_plane_dr_drill.sh). It seeds a source,
// runs the real CLI to export keys and take the backup, then writes one more
// row after the backup so the drill can observe the recovery-point loss. The
// fixture drops the source schema on exit, which together with removal of the
// source server is the simulated disaster. It also prepares the separate
// target installation files the drill restores into.
func TestControlPlaneDisasterRecoveryDrillSeed(t *testing.T) {
	root := os.Getenv("SHAPEBOX_DR_DRILL_DIR")
	if root == "" || os.Getenv("SHAPEBOX_TEST_RESTORE_DATABASE_URL") == "" {
		t.Skip("drill seed runs only inside the local drill")
	}
	// Use the same binary directory as control_plane_dr_drill_inner.sh.
	bin := os.Getenv("SHAPEBOX_DR_BIN")
	if bin == "" {
		bin = "/opt/acdr/bin"
	}
	if !filepath.IsAbs(bin) || filepath.Clean(bin) != bin {
		t.Fatal("SHAPEBOX_DR_BIN must be a clean absolute path")
	}
	cli := filepath.Join(bin, "control-plane-recovery")
	mk := func(p string) string {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	srcDir, keysDir, targetDir := mk(filepath.Join(root, "source")), mk(filepath.Join(root, "key-custody")), mk(filepath.Join(root, "target"))
	mk(filepath.Join(targetDir, "keys"))
	mk(filepath.Join(root, "backups"))
	src := seedRecoverySource(t, srcDir)
	// Object-store destination and credentials are recovery inputs held in
	// custody with the wrapped keys, not on the (lost) source host.
	var backendFile map[string]any
	rawBackend, err := os.ReadFile(filepath.Join(srcDir, "publication-backend.json"))
	if err != nil || json.Unmarshal(rawBackend, &backendFile) != nil {
		t.Fatal("drill requires the local S3 fixture")
	}
	creds, err := os.ReadFile(filepath.Join(srcDir, "publication-credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	writePrivate(t, filepath.Join(keysDir, "publication-credentials.json"), creds)
	backendFile["credentials_file"] = filepath.Join(keysDir, "publication-credentials.json")
	rawBackend, _ = json.Marshal(backendFile)
	writePrivate(t, filepath.Join(keysDir, "publication-backend.json"), rawBackend)
	tlsCert, tlsKey := selfSignedTLS(t, "original.dr.test")
	writePrivate(t, src.cfg.TLSCertFile, tlsCert)
	writePrivate(t, src.cfg.TLSKeyFile, tlsKey)
	configPath := writeServerConfig(t, srcDir, src.cfg)
	runCLI := func(args ...string) []byte {
		cmd := exec.Command(cli, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("control-plane-recovery %s failed", args[0])
		}
		return out
	}
	timings := map[string]any{}
	start := time.Now()
	runCLI("generate-wrapping-key", "--output", filepath.Join(keysDir, "wrapping.key"))
	runCLI("export-keys", "--config", configPath, "--wrapping-key", filepath.Join(keysDir, "wrapping.key"), "--output", filepath.Join(keysDir, "keys.bundle"))
	timings["key_export_seconds"] = time.Since(start).Seconds()
	start = time.Now()
	var manifest cprecovery.BackupManifest
	manifestBytes := runCLI("backup", "--config", configPath, "--output", filepath.Join(root, "backups", "backup-1"), "--postgres-bin", os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN"))
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatal(err)
	}
	timings["backup_seconds"] = time.Since(start).Seconds()
	timings["backup_completed_at"] = time.Now().UTC()
	timings["snapshot_at"] = manifest.SnapshotAt
	// Retain the backup command output digest before losing the source.
	// Require verification against the exact manifest the CLI emitted.
	pin := fmt.Sprintf("%x", sha256.Sum256(manifestBytes))
	timings["backup_manifest_sha256"] = pin
	timings["source_keys"] = manifest.Keys
	timings["backup_stages"] = manifest.Stages
	timings["inventory"] = manifest.Inventory
	timings["dump_bytes"] = manifest.Files["metadata.dump"].Bytes
	start = time.Now()
	runCLI("verify-backup", "--backup-manifest-sha256", pin, "--backup", filepath.Join(root, "backups", "backup-1"), "--publication-backend", filepath.Join(keysDir, "publication-backend.json"))
	timings["verify_backup_seconds"] = time.Since(start).Seconds()

	// One write after the backup: a recovery point objective is the data
	// written between the snapshot and the disaster.
	time.Sleep(2 * time.Second)
	if _, err := src.db.ExecContext(src.ctx, `INSERT INTO projects(id,name) VALUES('dr-after-backup','written after backup')`); err != nil {
		t.Fatal(err)
	}
	timings["last_source_write_at"] = time.Now().UTC()

	targetCert, targetKey := selfSignedTLS(t, "restored.dr.test")
	writePrivate(t, filepath.Join(targetDir, "tls.crt"), targetCert)
	writePrivate(t, filepath.Join(targetDir, "tls.key"), targetKey)
	writePrivate(t, filepath.Join(targetDir, "database-url"), []byte(withSearchPath(t, os.Getenv("SHAPEBOX_TEST_RESTORE_DATABASE_URL"), "shapebox_restored", src.schema)))
	target := config.Config{Listen: "127.0.0.1:9443", ExternalOrigin: "https://restored.dr.test:9443", DatabaseURLFile: filepath.Join(targetDir, "database-url"), TLSCertFile: filepath.Join(targetDir, "tls.crt"), TLSKeyFile: filepath.Join(targetDir, "tls.key"),
		NodeCACertFile: filepath.Join(targetDir, "keys", "node-ca.crt"), NodeCAKeyFile: filepath.Join(targetDir, "keys", "node-ca.key"), ExecutionSigningKeyFile: filepath.Join(targetDir, "keys", "execution.key"), RecoveryReceiptFile: filepath.Join(targetDir, "restore-receipt.json")}
	writeServerConfig(t, targetDir, target)
	impersonating := target
	impersonating.ExternalOrigin = src.cfg.ExternalOrigin
	raw, _ := json.Marshal(impersonating)
	writePrivate(t, filepath.Join(targetDir, "server-impersonating.json"), raw)
	wrongKey, _ := executiongrant.GenerateKey()
	writePrivate(t, filepath.Join(targetDir, "wrong-execution.key"), wrongKey)
	wrongKeyCfg := target
	wrongKeyCfg.ExecutionSigningKeyFile = filepath.Join(targetDir, "wrong-execution.key")
	raw, _ = json.Marshal(wrongKeyCfg)
	writePrivate(t, filepath.Join(targetDir, "server-wrong-key.json"), raw)
	// OPS-05 K1: the restored installation must refuse the source's keys.
	sourceKeysCfg := target
	sourceKeysCfg.NodeCACertFile, sourceKeysCfg.NodeCAKeyFile, sourceKeysCfg.ExecutionSigningKeyFile = src.cfg.NodeCACertFile, src.cfg.NodeCAKeyFile, src.cfg.ExecutionSigningKeyFile
	raw, _ = json.Marshal(sourceKeysCfg)
	writePrivate(t, filepath.Join(targetDir, "server-source-keys.json"), raw)
	timings["schema"] = src.schema
	raw, _ = json.MarshalIndent(timings, "", "  ")
	writePrivate(t, filepath.Join(root, "seed.json"), raw)
}

// otherMajorTools is a trusted directory whose pg_dump and pg_restore report
// the given major and fail if asked to do anything else.
func otherMajorTools(t *testing.T, major int) string {
	t.Helper()
	dir := recoveryDir(t)
	for _, name := range []string{"pg_dump", "pg_restore"} {
		body := fmt.Sprintf("#!/bin/sh\n[ \"$1\" = --version ] && echo '%s (PostgreSQL) %d.1' && exit 0\nexit 99\n", name, major)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// interruptedRestoreTools forwards version and archive listing calls. For
// restores it loses the success signal or occupies the preflighted receipt
// path only after the actual database transaction succeeded.
func interruptedRestoreTools(t *testing.T, bin, stage, receipt string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(recoveryDir(t))
	if err != nil {
		t.Fatal(err)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
	for _, name := range []string{"pg_dump", "pg_restore"} {
		body := "#!/bin/sh\nset -eu\n" + quote(filepath.Join(bin, name)) + " \"$@\"\n"
		if name == "pg_restore" {
			body += "case \" $* \" in *' --dbname='*) "
			if stage == "pg_restore" {
				body += "kill -TERM $$"
			} else {
				body += "umask 077; set -C; printf occupied > " + quote(receipt)
			}
			body += ";; esac\n"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
