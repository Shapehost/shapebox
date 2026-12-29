package cprecovery

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/securityepoch"
	"github.com/shapehost/shapebox/migrations"
)

// Recover two distinct scheduled points after the source has been removed.
// Both clusters and the retained copies may be on one physical host.
func TestScheduledFencedRecoveryPoints(t *testing.T) {
	testScheduledFencedRecoveryPoints(t, "")
}

func TestScheduledFencedStartup(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_RECOVERY_STARTUP") != "1" {
		t.Skip("requires opt-in control plane build and loopback TLS listeners")
	}
	testScheduledFencedRecoveryPoints(t, scheduledBinary(t))
}

func scheduledBinary(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "control-plane")
	if err := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "../../cmd/control-plane").Run(); err != nil {
		t.Fatal("build control plane", err)
	}
	return binary
}

func testScheduledFencedRecoveryPoints(t *testing.T, binary string) {
	source := testServer(t)
	target := testServerAt(t, os.Getenv("SHAPEBOX_TEST_RESTORE_DATABASE_URL"))
	if clusterID(t, source) == clusterID(t, target) {
		t.Fatal("separate restore cluster required")
	}
	var recovery string
	if binary != "" {
		recovery = filepath.Join(t.TempDir(), "control-plane-recovery")
		if err := exec.CommandContext(t.Context(), "go", "build", "-o", recovery, "../../cmd/control-plane-recovery").Run(); err != nil {
			t.Fatal("build recovery CLI", err)
		}
	}
	pg := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	retained := privateDir(t)
	var points [2]ScheduleStatus
	var recordPins [2]string
	// Keep the custody bundle and its wrapping key separate from both
	// encrypted backups. A fenced target must never install these keys.
	bundle := filepath.Join(privateDir(t), "source.bundle")
	wrap := filepath.Join(privateDir(t), "custody.key")
	if err := GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	var keys [2]string
	for i := range keys {
		keys[i] = filepath.Join(privateDir(t), "backup.key")
		if err := GenerateWrappingKey(keys[i]); err != nil {
			t.Fatal(err)
		}
	}
	var original, local, sourceDir, nodeID, pendingID string
	var sourceKeys KeyIdentity
	var prior scheduledSourceNode
	if !t.Run("schedule", func(t *testing.T) {
		s := testServer(t)
		server, name := publicSourceDB(t, s)
		original = name
		db := s.open(s.url(name, "", "", ""))
		sourceDir = filepath.Dir(server)
		inst, err := config.Load(server)
		if err != nil {
			t.Fatal(err)
		}
		_, sourceKeys, err = loadInstallationKeys(inst)
		if err != nil {
			t.Fatal(err)
		}
		custody := filepath.Join(privateDir(t), "custody.json")
		exported, err := ExportKeysWithIdentity(inst, wrap, bundle, custody)
		if err != nil || exported != sourceKeys {
			t.Fatal("source custody export", err)
		}
		cert, err := os.ReadFile(inst.NodeCACertFile)
		if err != nil {
			t.Fatal(err)
		}
		key, err := os.ReadFile(inst.NodeCAKeyFile)
		if err != nil {
			t.Fatal(err)
		}
		issuer, err := nodepki.LoadIssuer(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		store := enrollment.NewStore(db, issuer)
		ticket, err := store.Issue(t.Context(), "admin", "lab", "enroll", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		agentKey, csr, err := nodepki.GenerateAgentCSR()
		if err != nil {
			t.Fatal(err)
		}
		identity, err := store.Redeem(t.Context(), ticket.Token, csr)
		if err != nil {
			t.Fatal(err)
		}
		nodeID = identity.NodeID
		pending, err := store.Issue(t.Context(), "admin", "lab", "outstanding", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		pendingID = pending.ID
		prior = scheduledSourceNode{identity, agentKey, pending.Token}
		role, password := s.role(managedVerifyRole)
		verify := filepath.Join(privateDir(t), "verify.url")
		writeSecret(t, verify, []byte(s.url("postgres", role, password, "")+"\n"))
		local = privateDir(t)
		cfg := ScheduleConfig{
			Version: 1, ServerConfig: server, BackupRoot: local, PostgresBin: pg, VerifyDatabaseURLFile: verify,
			CustodyIdentityFile: custody, Offsite: scheduledCopyHook(t, retained), Timeout: "5m",
			Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30},
		}
		before := scratchDatabases(t, s.admin)
		for i := range points {
			// Recover at the compiled epoch and one epoch above it. REL-05
			// remains report-only, including startup from the later point.
			epoch := securityepoch.Current + i
			if o, err := migrations.ApplyAndObserveSecurityFloor(t.Context(), db, epoch); err != nil || o.Floor != epoch {
				t.Fatal("set source release floor", o, err)
			}
			if _, err := db.Exec(`INSERT INTO auth_sessions(id,user_id,token_hash,expires_at) VALUES($1,'admin',sha256(convert_to($1,'UTF8')),clock_timestamp()+interval '1 day')`, []string{"first", "second"}[i]); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec("UPDATE projects SET name=$1 WHERE id='project'", []string{"early", "late"}[i]); err != nil {
				t.Fatal(err)
			}
			// Scheduler entry names have second precision.
			if i > 0 {
				if delay := time.Until(points[0].StartedAt.Truncate(time.Second).Add(time.Second)); delay > 0 {
					time.Sleep(delay)
				}
			}
			cfg.EncryptionKeyFile = keys[i]
			status, err := (ScheduleRun{Config: cfg}).Run(t.Context())
			if err != nil || !status.Success || !status.Encrypted || status.SnapshotAt == nil ||
				status.Offsite.Result != "succeeded" || status.Offsite.LastSuccessAt == nil ||
				status.KeyIdentity == nil || status.KeyIdentity.Result != KeyIdentityExported ||
				status.RestoreCheck == nil || !status.RestoreCheck.Dropped || scratchDatabases(t, s.admin) != before {
				t.Fatal("schedule", i, status.FailedStage, err)
			}
			points[i] = status
			recordPins[i], _, err = hashProtectedContext(t.Context(), filepath.Join(local, status.Backup, recordFile))
			if err != nil {
				t.Fatal("pin local verification record", i, err)
			}
		}
		// The first point now exists only at the copy destination. Check
		// retention before the schedule subtest removes the whole source.
		deleted := points[1].Retention.Deleted
		if len(deleted) != 1 || deleted[0].Name != points[0].Backup || !absent(filepath.Join(local, points[0].Backup)) {
			t.Fatal("first local recovery point was not pruned")
		}
		if _, err := db.Exec("UPDATE projects SET name='after both' WHERE id='project'"); err != nil {
			t.Fatal(err)
		}
	}) {
		return
	}
	var exists bool
	if err := source.admin.QueryRow("SELECT EXISTS(SELECT FROM pg_database WHERE datname=$1)", original).Scan(&exists); err != nil || exists || !absent(local) || !absent(sourceDir) {
		t.Fatal("source cleanup", err)
	}
	if !points[0].SnapshotAt.Before(*points[1].SnapshotAt) || points[0].ManifestSHA256 == points[1].ManifestSHA256 {
		t.Fatal("expected distinct snapshots")
	}
	loss := time.Now() // First observation after verified source removal.
	bundlePin, _, err := hashProtectedContext(t.Context(), bundle)
	if err != nil {
		t.Fatal("retained custody bundle", err)
	}
	// The source verifier is gone. Give a separate target login CREATEDB
	// for scratch checks without granting it to the restore owners.
	verifyRole, verifyPassword := target.role(managedVerifyRole)
	verifyURL := filepath.Join(privateDir(t), "verify.url")
	writeSecret(t, verifyURL, []byte(target.url("postgres", verifyRole, verifyPassword, "")+"\n"))
	previous := []KeyIdentity{sourceKeys}
	var priorReceipt config.Config
	// Repeat the same late point with a different source-key disposition.
	for attempt, test := range []struct {
		point       int
		disposition string
	}{
		{1, SourceExecutionKeyRetained}, {0, SourceExecutionKeyRetained},
		{1, SourceExecutionKeyRetained}, {1, SourceExecutionKeyCompromised},
	} {
		attemptStart := time.Now()
		if attempt == 0 {
			attemptStart = loss
		}
		i := test.point
		p := points[i]
		if p.KeyIdentity.BundleSHA256 != bundlePin {
			t.Fatal("custody bundle changed", i)
		}
		entry := filepath.Join(retained, p.Backup)
		if pin, _, err := hashProtectedContext(t.Context(), filepath.Join(entry, recordFile)); err != nil || pin != recordPins[i] {
			t.Fatal("copied verification record changed", i, err)
		}
		files, err := entryListing(entry)
		if err != nil || len(files) != 2 {
			t.Fatal("entry", err)
		}
		record, verified, foreign := readRecord(entry, p.Backup, files)
		if !verified || foreign || !record.Encrypted || record.RestoreCheck != *p.RestoreCheck || record.ManifestSHA256 != p.ManifestSHA256 || !record.SnapshotAt.Equal(*p.SnapshotAt) {
			t.Fatal("unverified entry")
		}
		sealed := filepath.Join(entry, sealedFile)
		payload := record.Files[sealedFile]
		if digest, size, err := hashProtectedContext(t.Context(), sealed); err != nil || digest != payload.SHA256 || size != payload.Bytes {
			t.Fatal("copied sealed payload changed", i, err)
		}
		badOpenStart := time.Now()
		for _, bad := range []struct{ key, digest, reason string }{
			{keys[1-i], p.ManifestSHA256, "sealed with another key"},
			{keys[i], points[1-i].ManifestSHA256, "different manifest"},
		} {
			if _, err = OpenSealed(sealed, bad.key, bad.digest, ""); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), bad.reason) {
				t.Fatal("expected refusal", bad.reason, err)
			}
		}
		start := time.Now()
		opened := filepath.Join(privateDir(t), "opened")
		if got, err := OpenSealed(sealed, keys[i], p.ManifestSHA256, opened); err != nil || got != p.ManifestSHA256 {
			t.Fatal("unseal", err)
		}
		var verifyRefusal time.Duration
		if !t.Run("copied_verify_"+strconv.Itoa(attempt), func(t *testing.T) {
			before := scratchDatabases(t, target.admin)
			opts := RestoreCheckOptions{
				Backup: opened, BackupManifestSHA256: points[1-i].ManifestSHA256,
				DatabaseURLFile: verifyURL, PostgresBin: pg, Timeout: 5 * time.Minute,
			}
			badStart := time.Now()
			refused, err := VerifyRestore(t.Context(), opts)
			verifyRefusal = time.Since(badStart)
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "manifest changed") ||
				refused != (RestoreCheck{}) || scratchDatabases(t, target.admin) != before {
				t.Fatal("expected wrong pin refusal before scratch creation", err)
			}
			opts.BackupManifestSHA256 = p.ManifestSHA256
			verifyStart := time.Now()
			rc, err := VerifyRestore(t.Context(), opts)
			elapsed := time.Since(verifyStart)
			if err != nil || !rc.Dropped || rc.Database == "" || rc.Database == record.RestoreCheck.Database ||
				rc.Tables != record.RestoreCheck.Tables || rc.Rows != record.RestoreCheck.Rows || scratchDatabases(t, target.admin) != before {
				t.Fatal("copied restore check or scratch cleanup failed", err)
			}
			t.Logf("copied verification attempt=%d point=%d tables=%d rows=%d verify_ms=%d through_cleanup=%s wrong_pin=%s",
				attempt, i, rc.Tables, rc.Rows, rc.Millis, elapsed, verifyRefusal)
		}) {
			return
		}
		// Both recovery points use the same authority keys. Custody evidence
		// must still identify the selected copy.
		badCustody := time.Now()
		if got, digest, err := VerifyKeyBundlePinned(opened, bundle, wrap, points[1-i].ManifestSHA256); !errors.Is(err, ErrRefused) ||
			!strings.Contains(err.Error(), "manifest changed") || !got.empty() || digest != "" {
			t.Fatal("custody accepted another recovery point", i, err)
		}
		// Run only the custody command with these paths. The startup
		// process and fenced restore never receive the source keys.
		custody := func(pin string) ([]byte, error) {
			cmd := exec.CommandContext(t.Context(), recovery, "verify-key-bundle", "--backup", opened,
				"--keys", bundle, "--wrapping-key", wrap, "--backup-manifest-sha256", pin)
			cmd.Env = []string{}
			return cmd.Output()
		}
		if recovery != "" {
			raw, err := custody(points[1-i].ManifestSHA256)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(raw) != 0 || !strings.Contains(string(exit.Stderr), "manifest changed from the expected digest") {
				t.Fatal("expected CLI refusal without custody output", i)
			}
		}
		verifyRefusal += time.Since(badCustody)
		if got, digest, err := VerifyKeyBundlePinned(opened, bundle, wrap, p.ManifestSHA256); err != nil || got != sourceKeys || digest != p.ManifestSHA256 {
			t.Fatal("source custody verification", i, err)
		}
		if recovery != "" {
			raw, err := custody(p.ManifestSHA256)
			var evidence struct {
				Status string      `json:"key_bundle"`
				Keys   KeyIdentity `json:"keys"`
				Pin    string      `json:"backup_manifest_sha256"`
			}
			if err != nil || strictJSON(raw, &evidence) != nil || evidence.Status != "verified" || evidence.Keys != sourceKeys || evidence.Pin != p.ManifestSHA256 {
				t.Fatal("wrong CLI custody evidence", i)
			}
			t.Logf("verified CLI custody and refused alternate recovery point attempt=%d", attempt)
		}
		provision := time.Now()
		owner, pw := target.role(managedRestoreRole)
		name := target.database(owner)
		dsn := target.url(name, owner, pw, "public")
		fresh := newRestoreTarget(t, name, dsn)
		restoreChecks := time.Now()
		opts := RestoreOptions{Backup: opened, BackupManifestSHA256: points[1-i].ManifestSHA256, TargetConfigPath: fresh.configPath, PostgresBin: pg, Mode: ModeFenced, SourceExecutionKey: test.disposition, Timeout: 5 * time.Minute}
		if refused, err := Restore(t.Context(), opts); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "manifest changed") || refused.Completed {
			t.Fatal("expected refusal for another recovery point", err)
		}
		fresh.untouched(t, target, "public")
		opts.BackupManifestSHA256 = p.ManifestSHA256
		if test.disposition == SourceExecutionKeyCompromised {
			// All four slots can be used by unrelated predecessors. Listing
			// the source instead must fail before any target changes.
			fresh.cfg.ExecutionRetiredPublicKeys = otherPublicKeys(t, maxRetiredExecutionKeys)
			t.Run("compromised_preflight", func(t *testing.T) {
				bad := fresh.cfg
				bad.ExecutionRetiredPublicKeys = append([]string{sourceKeys.ExecutionSigningPublicKey}, fresh.cfg.ExecutionRetiredPublicKeys[1:]...)
				raw, err := json.Marshal(bad)
				if err != nil {
					t.Fatal(err)
				}
				badOpts := opts
				badOpts.TargetConfigPath = filepath.Join(privateDir(t), "listed.json")
				writeSecret(t, badOpts.TargetConfigPath, raw)
				if refused, err := Restore(t.Context(), badOpts); !errors.Is(err, ErrRefused) || refused.Completed || !strings.Contains(err.Error(), "compromised source execution key") {
					t.Fatal("expected compromised signer refusal", err)
				}
				fresh.untouched(t, target, "public")
			})
			raw, err := json.Marshal(fresh.cfg)
			if err != nil {
				t.Fatal(err)
			}
			writeSecret(t, fresh.configPath, raw)
		}
		restoreStart := time.Now()
		result, err := Restore(t.Context(), opts)
		restored := time.Now()
		if err != nil || !result.Completed || result.CleanupSyncUnconfirmed {
			t.Fatal("restore", err)
		}
		expected, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		fresh.cfg.RecoveryReceiptSHA256 = sha256Hex(append(expected, '\n'))
		db := target.open(dsn)
		r, err := LoadConfiguredReceipt(fresh.cfg)
		if err != nil || r.Mode != ModeFenced || r.SourceExecutionKey != test.disposition || r.BackupManifestSHA256 != p.ManifestSHA256 || !r.SourceSnapshotAt.Equal(*p.SnapshotAt) || r.CheckDatabase(t.Context(), db) != nil || r.Fencing == nil || r.Fencing.RevokedSessions != int64(i+1) || r.Fencing.RevokedNodes != 1 || r.Fencing.RetiredCertificates != 1 || r.Fencing.ExpiredEnrollment != 1 {
			t.Fatal("fenced receipt", err)
		}
		material, installed, err := loadInstallationKeys(fresh.cfg)
		if err != nil || installed != r.Keys || r.SourceKeys == nil || *r.SourceKeys != sourceKeys || r.CheckKeys([]byte(material.NodeCACertPEM), installed.ExecutionSigningPublicKey) != nil {
			t.Fatal("installed key identity", err)
		}
		for _, old := range previous {
			if installed.sharesKey(old) || r.CheckKeys([]byte(material.NodeCACertPEM), old.ExecutionSigningPublicKey) == nil {
				t.Fatal("reused target keys")
			}
		}
		previous = append(previous, installed)
		var fenced bool
		if err = db.QueryRow(`SELECT n.state='Revoked' AND n.revoked_at IS NOT NULL AND c.status='retired' AND c.overlap_until IS NULL
 AND EXISTS (SELECT FROM enrollment_tickets WHERE id=$2 AND consumed_at IS NULL AND expires_at<=clock_timestamp())
 FROM nodes n JOIN node_certificates c ON c.node_id=n.id WHERE n.id=$1`, nodeID, pendingID).Scan(&fenced); err != nil || !fenced {
			t.Fatal("node or enrollment not fenced", err)
		}
		var marker string
		var revoked string
		if err = db.QueryRow(`SELECT name,(SELECT string_agg(CASE WHEN revoked_at IS NULL THEN 'active' ELSE id END,',' ORDER BY id)
 FROM auth_sessions) FROM projects WHERE id='project'`).Scan(&marker, &revoked); err != nil || revoked != []string{"first", "first,second"}[i] || marker != []string{"early", "late"}[i] {
			t.Fatal("restored contents", err)
		}
		floor, err := migrations.ReadSecurityFloor(t.Context(), db)
		if err != nil || floor.Floor != securityepoch.Current+i {
			t.Fatal("wrong release floor at restored point", floor, err)
		}
		// Exclude the subsequent CA replacement drill from the recovery interval.
		checked := time.Now()
		if binary != "" {
			timing := scheduledStartup(t, binary, recovery, fresh, db, prior, floor.Floor, attempt, priorReceipt, test.disposition)
			checked = timing.checked
			stamps := []time.Time{attemptStart, badOpenStart, start, provision, restoreChecks, restoreStart, restored, timing.started, timing.ready, timing.enrollmentStart, timing.enrolled, checked}
			for j := 1; j < len(stamps); j++ {
				if stamps[j].Before(stamps[j-1]) {
					t.Fatal("out of order recovery measurement", j)
				}
			}
			v, err := VerifyBackupPinned(opened, p.ManifestSHA256)
			if err != nil || len(v.Artifacts.References) != 0 || v.Manifest.PgDump == "" || v.Manifest.Files[dumpFile].Bytes <= 0 {
				t.Fatal("unexpected metadata-only recovery inventory", err)
			}
			t.Logf("fenced inventory attempt=%d pg_dump=%q dump_bytes=%d references=0 logical_mib=0", attempt, v.Manifest.PgDump, v.Manifest.Files[dumpFile].Bytes)
			stages, err := json.Marshal(r.Stages)
			if err != nil || len(r.Stages) == 0 {
				t.Fatal("missing restore stages", err)
			}
			refusals := start.Sub(badOpenStart) + verifyRefusal + restoreStart.Sub(restoreChecks) + timing.refusalChecks
			t.Logf("fenced rehearsal attempt=%d point=%d to_ready=%s provision=%s restore=%s startup=%s refusal_checks=%s enrollment_probe=%s stages=%s",
				attempt, i, timing.ready.Sub(attemptStart), restoreChecks.Sub(provision), restored.Sub(restoreStart), timing.ready.Sub(timing.started), refusals, timing.enrolled.Sub(timing.enrollmentStart), stages)
			priorReceipt = fresh.cfg
			if got, err := migrations.ReadSecurityFloor(t.Context(), db); err != nil || got != floor {
				t.Fatal("restored startup changed release floor", got, err)
			}
		}
		t.Logf("point=%d signer=%s tables=%d rows=%d revoked=%d snapshot age at source removal=%s open through checks=%s", i, test.disposition, p.RestoreCheck.Tables, p.RestoreCheck.Rows, r.Fencing.RevokedSessions, loss.Sub(*p.SnapshotAt), checked.Sub(start))
	}
}
