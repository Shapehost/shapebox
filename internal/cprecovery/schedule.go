package cprecovery

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/metrics"
)

// Scheduled backups (OPS-03). One run takes a consistent backup into a new
// entry directory under the backup root, checks its sealed digests, restores
// it into a scratch database and compares the inventory, optionally seals it
// with a backup encryption key, writes the entry's verification record last,
// optionally hands the entry to an operator-supplied off-site hook, prunes old
// entries under a bounded, logged retention policy and writes a status file
// and an optional Prometheus textfile for the backup alerts.

const (
	scheduleVersion = 1
	recordFile      = "verification.json"
	recordFormat    = "agents-cloud-control-plane-backup-verification-v1"
	statusFile      = "status.json"
	statusFormat    = "agents-cloud-control-plane-backup-status-v1"
	lockFile        = ".lock"
	maxEntryFiles   = 16
)

var entryName = regexp.MustCompile(`^cp-[0-9]{8}T[0-9]{6}Z$`)

// entryFiles are the only names an entry may hold; deletion removes nothing else.
var entryFiles = map[string]bool{dumpFile: true, inventoryFile: true, artifactsFile: true, manifestFile: true, sealedFile: true, recordFile: true}

// ScheduleConfig is the strict JSON configuration of scheduled backups. It
// holds paths and bounds only, never credentials.
type ScheduleConfig struct {
	Version int `json:"version"`
	// ServerConfig is the installed control-plane configuration to back up.
	ServerConfig string `json:"server_config"`
	// BackupRoot is an existing private (0700) directory owned by the user
	// the job runs as. Entries are created in it as cp-YYYYMMDDTHHMMSSZ.
	BackupRoot  string `json:"backup_root"`
	PostgresBin string `json:"postgres_bin"`
	// VerifyDatabaseURLFile is a protected postgres:// URL of a maintenance
	// database on a scratch server, for a role that may create databases.
	VerifyDatabaseURLFile string `json:"verify_database_url_file"`
	// EncryptionKeyFile, when set, seals every verified entry and removes
	// its plaintext files (a 32-byte hex key from generate-wrapping-key).
	EncryptionKeyFile string `json:"encryption_key_file,omitempty"`
	// MetricsTextfile, when set, is a .prom file rewritten after every run
	// for a node_exporter textfile collector.
	MetricsTextfile string `json:"metrics_textfile,omitempty"`
	// CustodyIdentityFile, when set, is the custody-identity.json that
	// export-keys wrote for the newest key bundle (OPS-05 K6). Every run that
	// produces a verified entry compares the entry's recorded key identity
	// with it and reports, and exits non-zero, when the bundle no longer
	// matches, so a takeover of today's backups would refuse that bundle.
	// The verified entry is kept either way.
	CustodyIdentityFile string          `json:"custody_identity_file,omitempty"`
	Timeout             string          `json:"timeout,omitempty"`
	Retention           RetentionPolicy `json:"retention"`
	Offsite             *OffsiteHook    `json:"offsite,omitempty"`

	timeout time.Duration
}

// RetentionPolicy keeps, among verified entries, the newest one of each of the
// newest Daily UTC days and of the newest Weekly ISO weeks, then removes the
// oldest kept entries while the stored bytes exceed MaxTotalBytes. The newest
// verified entry is never removed. There is no product default: the policy is
// the operator's (D-06).
type RetentionPolicy struct {
	Daily         int   `json:"daily"`
	Weekly        int   `json:"weekly"`
	MaxTotalBytes int64 `json:"max_total_bytes"`
	// MaxDeletionsPerRun bounds one run's removals (default 16); the rest
	// wait for the next run and are reported as deferred.
	MaxDeletionsPerRun int `json:"max_deletions_per_run,omitempty"`
	// KeepFailedAttempts is how many incomplete entries newer than the newest
	// verified entry are kept for diagnosis (default 2).
	KeepFailedAttempts int `json:"keep_failed_attempts,omitempty"`
}

// OffsiteHook is an optional operator-supplied executable that copies one
// sealed entry to a destination it alone knows. The product names no
// destination or provider (D-05).
type OffsiteHook struct {
	Command string `json:"command"`
	Timeout string `json:"timeout,omitempty"`

	timeout time.Duration
}

func cleanAbs(p string) bool { return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p }

func boundedDuration(raw string, def, low, high time.Duration) (time.Duration, error) {
	if raw == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < low || d > high {
		return 0, fmt.Errorf("must be a duration between %s and %s", low, high)
	}
	return d, nil
}

// readTrustedFile reads a non-secret configuration file that must not be
// writable by anyone but its owner, who is root or the effective user.
func readTrustedFile(path string, limit int64) ([]byte, error) {
	if !cleanAbs(path) {
		return nil, errors.New("path must be clean and absolute")
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("file unavailable")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || (sys.Uid != 0 && sys.Uid != uint32(os.Geteuid())) || st.Size() > limit {
		return nil, errors.New("file must be a regular file owned by root or the operator, not group/world writable and bounded")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("file unavailable")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.New("file exceeds bound")
	}
	return raw, nil
}

// LoadSchedule reads and validates a schedule configuration.
func LoadSchedule(path string) (ScheduleConfig, error) {
	var c ScheduleConfig
	raw, err := readTrustedFile(path, 64<<10)
	if err != nil {
		return c, errors.New("schedule configuration: " + err.Error())
	}
	if err = strictJSON(raw, &c); err != nil {
		return c, errors.New("schedule configuration is malformed")
	}
	return c, c.validate()
}

func (c *ScheduleConfig) validate() error {
	bad := func(field, why string) error { return fmt.Errorf("schedule configuration: %s %s", field, why) }
	if c.Version != scheduleVersion {
		return bad("version", "must be 1")
	}
	for field, p := range map[string]string{"server_config": c.ServerConfig, "backup_root": c.BackupRoot, "postgres_bin": c.PostgresBin, "verify_database_url_file": c.VerifyDatabaseURLFile} {
		if !cleanAbs(p) {
			return bad(field, "must be a clean absolute path")
		}
	}
	if c.EncryptionKeyFile != "" && !cleanAbs(c.EncryptionKeyFile) {
		return bad("encryption_key_file", "must be a clean absolute path")
	}
	if c.CustodyIdentityFile != "" && !cleanAbs(c.CustodyIdentityFile) {
		return bad("custody_identity_file", "must be a clean absolute path")
	}
	if c.MetricsTextfile != "" && (!cleanAbs(c.MetricsTextfile) || !strings.HasSuffix(c.MetricsTextfile, ".prom") || strings.HasPrefix(filepath.Base(c.MetricsTextfile), ".")) {
		return bad("metrics_textfile", "must be a clean absolute path to a .prom file")
	}
	var err error
	if c.timeout, err = boundedDuration(c.Timeout, time.Hour, time.Minute, 24*time.Hour); err != nil {
		return bad("timeout", err.Error())
	}
	r := &c.Retention
	switch {
	case r.Daily < 1 || r.Daily > 366:
		return bad("retention.daily", "must be 1-366")
	case r.Weekly < 0 || r.Weekly > 520:
		return bad("retention.weekly", "must be 0-520")
	case r.MaxTotalBytes < 1<<30:
		return bad("retention.max_total_bytes", "must be at least 1 GiB")
	case r.MaxDeletionsPerRun < 0 || r.MaxDeletionsPerRun > 1024:
		return bad("retention.max_deletions_per_run", "must be 1-1024")
	case r.KeepFailedAttempts < 0 || r.KeepFailedAttempts > 32:
		return bad("retention.keep_failed_attempts", "must be 1-32")
	}
	if r.MaxDeletionsPerRun == 0 {
		r.MaxDeletionsPerRun = 16
	}
	if r.KeepFailedAttempts == 0 {
		r.KeepFailedAttempts = 2
	}
	if c.Offsite != nil {
		if !cleanAbs(c.Offsite.Command) {
			return bad("offsite.command", "must be a clean absolute path")
		}
		// Tenant metadata leaves the host only sealed.
		if c.EncryptionKeyFile == "" {
			return bad("offsite", "requires encryption_key_file: entries leave the host only sealed")
		}
		if c.Offsite.timeout, err = boundedDuration(c.Offsite.Timeout, 30*time.Minute, time.Minute, 12*time.Hour); err != nil {
			return bad("offsite.timeout", err.Error())
		}
	}
	return nil
}

// BackupRecord is written last into a verified entry. Its presence is what
// makes the entry verified for retention.
type BackupRecord struct {
	Format          string                `json:"format"`
	Name            string                `json:"name"`
	CreatedAt       time.Time             `json:"created_at"`
	SnapshotAt      time.Time             `json:"snapshot_at"`
	VerifiedAt      time.Time             `json:"verified_at"`
	ManifestSHA256  string                `json:"manifest_sha256"`
	Inventory       InventorySummary      `json:"inventory"`
	RestoreCheck    RestoreCheck          `json:"restore_check"`
	Encrypted       bool                  `json:"encrypted"`
	EncryptionKeyID string                `json:"encryption_key_id,omitempty"`
	Files           map[string]FileDigest `json:"files"`
}

// ScheduleStatus is written to status.json after every run. It carries no
// credentials or row data.
type ScheduleStatus struct {
	Format         string          `json:"format"`
	StartedAt      time.Time       `json:"started_at"`
	FinishedAt     time.Time       `json:"finished_at"`
	Success        bool            `json:"success"`
	FailedStage    string          `json:"failed_stage,omitempty"`
	Reason         string          `json:"reason,omitempty"`
	Backup         string          `json:"backup,omitempty"`
	SnapshotAt     *time.Time      `json:"snapshot_at,omitempty"`
	ManifestSHA256 string          `json:"manifest_sha256,omitempty"`
	RestoreCheck   *RestoreCheck   `json:"restore_check,omitempty"`
	Encrypted      bool            `json:"encrypted"`
	Offsite        OffsiteStatus   `json:"offsite"`
	Retention      RetentionStatus `json:"retention"`
	Stages         []Stage         `json:"stages"`
	// KeyIdentity is present only when custody_identity_file is configured.
	KeyIdentity *KeyIdentityStatus `json:"key_identity,omitempty"`
}

// Key identity check results (OPS-05 K6).
const (
	// KeyIdentityExported: the custody identity's bundle holds the keys the
	// new entry records.
	KeyIdentityExported = "exported"
	// KeyIdentityUnexported: it does not; the newest bundle cannot serve a
	// takeover restore of this entry. Export the keys again.
	KeyIdentityUnexported = "unexported"
	// KeyIdentityUnavailable: the custody identity could not be read.
	KeyIdentityUnavailable = "unavailable"
	// KeyIdentitySkipped: the run produced no verified entry to compare.
	KeyIdentitySkipped = "skipped"
)

// KeyIdentityStatus is the result of comparing a run's verified entry with
// the configured custody identity.
type KeyIdentityStatus struct {
	Result string `json:"result"`
	Reason string `json:"reason,omitempty"`
	// BundleCreatedAt and BundleSHA256 name the bundle the custody identity
	// describes, when it could be read.
	BundleCreatedAt *time.Time `json:"bundle_created_at,omitempty"`
	BundleSHA256    string     `json:"bundle_sha256,omitempty"`
}

// checkKeyIdentity compares the key identity a verified entry records with
// the custody identity file.
func checkKeyIdentity(path string, recorded KeyIdentity) KeyIdentityStatus {
	ci, err := LoadCustodyIdentity(path)
	if err != nil {
		return KeyIdentityStatus{Result: KeyIdentityUnavailable, Reason: "custody_identity_unavailable: " + sanitizeReason(err)}
	}
	created := ci.BundleCreatedAt
	st := KeyIdentityStatus{Result: KeyIdentityExported, BundleCreatedAt: &created, BundleSHA256: ci.BundleSHA256}
	if !ci.Covers(recorded) {
		st.Result, st.Reason = KeyIdentityUnexported, "key_identity_unexported: the live authority keys differ from the newest exported key bundle; run export-keys"
	}
	return st
}

type OffsiteStatus struct {
	Configured    bool       `json:"configured"`
	Result        string     `json:"result"`
	ExitCode      int        `json:"exit_code,omitempty"`
	Millis        int64      `json:"duration_ms,omitempty"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
}

// Only carry success evidence from a state the v1 scheduler can publish.
// A failed hook may have no exit code (refused or failed to start), or
// report -1 if killed. A skipped or disabled hook can carry earlier history.
func (s ScheduleStatus) validCopyHistory(raw []byte) bool {
	o := s.Offsite
	if o.LastSuccessAt == nil || o.Millis < 0 {
		return false
	}
	// strictJSON has already checked types and field names, but a missing
	// boolean or explicit null can decode as a legitimate zero value.
	var fields struct {
		Offsite map[string]json.RawMessage `json:"offsite"`
	}
	if jsonv2.Unmarshal(raw, &fields) != nil || fields.Offsite["configured"] == nil {
		return false
	}
	for _, k := range []string{"configured", "exit_code", "duration_ms"} {
		if v, ok := fields.Offsite[k]; ok && (len(v) == 0 || bytes.Equal(v, []byte("null"))) {
			return false
		}
	}
	switch o.Result {
	case "succeeded":
		return o.Configured && o.ExitCode == 0 && !o.LastSuccessAt.Before(s.StartedAt)
	case "failed":
		return o.Configured && o.ExitCode >= -1 && o.ExitCode <= 255
	case "timed_out":
		return o.Configured && o.ExitCode == 0
	case "skipped", "not_configured":
		return o.Configured == (o.Result == "skipped") && o.ExitCode == 0 && o.Millis == 0
	default:
		return false
	}
}

type RetentionStatus struct {
	Verified                 int            `json:"verified"`
	Incomplete               int            `json:"incomplete"`
	Foreign                  int            `json:"foreign"`
	FutureDated              int            `json:"future_dated"`
	StoredBytes              int64          `json:"stored_bytes"`
	MaxBytes                 int64          `json:"max_total_bytes"`
	OverBound                bool           `json:"over_bound"`
	NewestVerified           string         `json:"newest_verified,omitempty"`
	NewestVerifiedSnapshotAt *time.Time     `json:"newest_verified_snapshot_at,omitempty"`
	Deleted                  []DeletedEntry `json:"deleted"`
	Deferred                 int            `json:"deferred"`
	Refused                  int            `json:"refused"`
}

type DeletedEntry struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
	Bytes  int64  `json:"bytes"`
}

// ScheduleRun is one invocation of the scheduled job.
type ScheduleRun struct {
	Config ScheduleConfig
	// Log receives one JSON line per retention deletion or refusal.
	Log io.Writer
	// Now is the clock for entry names and status times (time.Now if nil).
	Now func() time.Time
}

func (s ScheduleRun) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s ScheduleRun) log(event string, fields map[string]any) {
	if s.Log == nil {
		return
	}
	fields["event"] = event
	raw, _ := json.Marshal(fields)
	s.Log.Write(append(raw, '\n'))
}

// guardBackupRoot requires an existing 0700 directory owned by the
// effective user, outside any Git work tree.
func guardBackupRoot(root string) error {
	if !cleanAbs(root) {
		return errors.New("backup root must be clean and absolute")
	}
	st, err := os.Lstat(root)
	if err != nil || st.Mode() != os.ModeDir|0o700 {
		return errors.New("backup root must be an existing private (0700) directory")
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != uint32(os.Geteuid()) {
		return errors.New("backup root must be owned by the user the job runs as")
	}
	return guardOutputParent(filepath.Join(root, "probe"))
}

func lockRoot(root string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(root, lockFile), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, errors.New("backup root lock unavailable")
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another scheduled backup is running")
	}
	return f, nil
}

// Run performs one scheduled backup. The returned status is also written to
// status.json; the error is non-nil when the run did not produce a verified
// entry or its status could not be recorded.
func (s ScheduleRun) Run(ctx context.Context) (ScheduleStatus, error) {
	c := s.Config
	if err := c.validate(); err != nil {
		return ScheduleStatus{}, err
	}
	s.Config = c
	if err := guardBackupRoot(c.BackupRoot); err != nil {
		return ScheduleStatus{}, refuse("schedule", err.Error())
	}
	lock, err := lockRoot(c.BackupRoot)
	if err != nil {
		return ScheduleStatus{}, refuse("schedule", err.Error())
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	st := ScheduleStatus{Format: statusFormat, StartedAt: s.now(), Offsite: OffsiteStatus{Configured: c.Offsite != nil, Result: "not_configured"}}
	// Ambiguous prior evidence must not suppress the off-site stale alert.
	// Older v1 records may omit fields added since their publication.
	var prev ScheduleStatus
	if raw, err := readProtected(filepath.Join(c.BackupRoot, statusFile), 1<<20); err == nil && strictJSON(raw, &prev) == nil && prev.Format == statusFormat && prev.validCopyHistory(raw) {
		// A carried success may predate the previous run, but cannot come
		// after it or this run's start. Future times suppress stale alerts.
		if last := prev.Offsite.LastSuccessAt; last != nil && last.After(time.Unix(0, 0)) && !last.After(prev.FinishedAt) && !last.After(st.StartedAt) {
			st.Offsite.LastSuccessAt = last
		}
	}
	clock := &stageClock{}
	fail := func(stage string, err error) {
		st.Success, st.FailedStage, st.Reason = false, stage, sanitizeReason(err)
	}
	st.Backup = "cp-" + st.StartedAt.Format("20060102T150405Z")
	entry := filepath.Join(c.BackupRoot, st.Backup)
	var record BackupRecord
	var recorded KeyIdentity
	ok := func() bool {
		clock.begin("configuration")
		cfg, err := config.Load(c.ServerConfig)
		if err != nil {
			fail("configuration", errors.New("invalid control-plane configuration"))
			return false
		}
		clock.begin("backup")
		m, err := Backup(ctx, BackupOptions{Config: cfg, Output: entry, PostgresBin: c.PostgresBin, Timeout: c.timeout})
		if err != nil {
			fail("backup", err)
			return false
		}
		snapshot := m.SnapshotAt
		st.SnapshotAt = &snapshot
		clock.begin("verify_files")
		v, err := VerifyBackup(entry)
		if err != nil {
			fail("verify_files", err)
			return false
		}
		// Pin the writer's exact manifest across every subsequent reopen.
		raw, err := privateJSON(m)
		if err != nil || sha256Hex(raw) != v.ManifestSHA256 {
			fail("verify_files", errors.New("manifest changed after backup"))
			return false
		}
		st.ManifestSHA256 = v.ManifestSHA256
		recorded = v.Manifest.Keys
		clock.begin("verify_restore")
		rc, err := VerifyRestore(ctx, RestoreCheckOptions{
			Backup: entry, BackupManifestSHA256: v.ManifestSHA256,
			DatabaseURLFile: c.VerifyDatabaseURLFile, PostgresBin: c.PostgresBin, Timeout: c.timeout,
		})
		st.RestoreCheck = &rc
		if err != nil {
			fail("verify_restore", err)
			return false
		}
		record = BackupRecord{Format: recordFormat, Name: st.Backup, CreatedAt: m.CreatedAt, SnapshotAt: m.SnapshotAt, ManifestSHA256: v.ManifestSHA256, Inventory: m.Inventory, RestoreCheck: rc, Files: map[string]FileDigest{}}
		if c.EncryptionKeyFile != "" {
			clock.begin("seal")
			sealed, keyID, err := SealBackup(entry, c.EncryptionKeyFile, v.ManifestSHA256)
			if err != nil {
				fail("seal", err)
				return false
			}
			for _, name := range sealOrder {
				if err = os.Remove(filepath.Join(entry, name)); err != nil {
					fail("seal", errors.New("plaintext backup files could not be removed after sealing"))
					return false
				}
			}
			if err = syncDir(entry); err != nil {
				fail("seal", errors.New("entry directory sync failed"))
				return false
			}
			record.Encrypted, record.EncryptionKeyID, record.Files[sealedFile] = true, keyID, sealed
		} else {
			for name, d := range v.Manifest.Files {
				record.Files[name] = d
			}
			record.Files[manifestFile] = FileDigest{SHA256: v.ManifestSHA256, Bytes: int64(len(raw))}
		}
		clock.begin("record")
		record.VerifiedAt = s.now()
		// Retention deliberately checks sizes only. A changed payload must
		// never acquire a verification record and displace a prior backup.
		names := sealOrder
		if record.Encrypted {
			names = []string{sealedFile}
		}
		for _, name := range names {
			want := record.Files[name]
			sum, n, err := hashProtectedContext(ctx, filepath.Join(entry, name))
			if err != nil || sum != want.SHA256 || n != want.Bytes {
				fail("record", errors.New("backup payload could not be verified before publication"))
				return false
			}
		}
		if ctx.Err() != nil || !record.validForRetention(st.Backup) {
			fail("record", errors.New("verification record invalid or run canceled"))
			return false
		}
		if err = createPrivateJSON(filepath.Join(entry, recordFile), record); err != nil {
			fail("record", err)
			return false
		}
		st.Encrypted = record.Encrypted
		return true
	}()
	// Pin the verified entry before handing its path to the off-site hook.
	var current backupEntry
	if ok {
		current = inspectEntry(entry)
	}
	st.Success = ok
	if c.CustodyIdentityFile != "" {
		ki := KeyIdentityStatus{Result: KeyIdentitySkipped}
		if ok {
			clock.begin("key_identity")
			ki = checkKeyIdentity(c.CustodyIdentityFile, recorded)
		}
		st.KeyIdentity = &ki
	}
	if c.Offsite != nil {
		st.Offsite.Result = "skipped"
		if ok {
			clock.begin("offsite")
			if err := s.copyAndRecheck(ctx, current, record.Files[sealedFile], &st.Offsite, clock); err != nil {
				current.Verified = false
				fail("record", err)
				ok = false
			}
		}
	}
	clock.begin("retention")
	st.Retention = s.pruneRun(st.Success, current, st.KeyIdentity)
	clock.end()
	st.Stages = clock.stages
	st.FinishedAt = s.now()
	// The wall clock can also move backwards during this run.
	if last := st.Offsite.LastSuccessAt; last != nil && last.After(st.FinishedAt) {
		st.Offsite.LastSuccessAt = nil
	}

	var errs []string
	if err := writeStatus(c.BackupRoot, st); err != nil {
		errs = append(errs, "status file could not be written")
	}
	if c.MetricsTextfile != "" {
		if err := writeTextfile(c.MetricsTextfile, st); err != nil {
			errs = append(errs, "metrics textfile could not be written: "+err.Error())
		}
	}
	if !ok {
		return st, refuse("schedule", "run failed at "+st.FailedStage+": "+st.Reason)
	}
	if ki := st.KeyIdentity; ki != nil && ki.Result != KeyIdentityExported {
		errs = append(errs, "verified backup "+st.Backup+" kept, but its key identity check is "+ki.Result+": "+ki.Reason)
	}
	if len(errs) > 0 {
		return st, refuse("schedule", strings.Join(errs, "; "))
	}
	return st, nil
}

// Keep the pending marker outside the directory passed to the hook.
// An interrupted handoff must remain visible after the root lock is lost.
func copyPendingPath(entry string) string {
	return filepath.Join(filepath.Dir(entry), "."+filepath.Base(entry)+".copy-pending")
}

func copyPending(entry string) bool {
	_, err := os.Lstat(copyPendingPath(entry))
	return !os.IsNotExist(err)
}

func (s ScheduleRun) copyAndRecheck(ctx context.Context, e backupEntry, want FileDigest, status *OffsiteStatus, clock *stageClock) error {
	root := s.Config.BackupRoot
	if !e.Verified || !e.Record.Encrypted || e.Record.Files[sealedFile] != want || guardBackupRoot(root) != nil {
		return errors.New("local entry unavailable before off-site copy")
	}
	marker := copyPendingPath(e.Path)
	content := []byte(want.SHA256 + "\n")
	if err := createPrivateFile(marker, content); err != nil {
		return errors.New("pending copy marker could not be published")
	}
	pin, info, err := openProtected(marker)
	if err != nil {
		return errors.New("pending copy marker unavailable")
	}
	defer pin.Close()
	*status = s.offsite(ctx, e.Path, e.Name, status.LastSuccessAt)
	clock.begin("recheck_seal")
	if err := guardBackupRoot(root); err != nil {
		return errors.New("backup root changed during off-site copy")
	}
	if err := e.recheckSeal(ctx, want); err != nil {
		return err
	}
	// A failed copy can leave a good local backup. Only the local
	// integrity check authorizes clearing this run's own marker.
	raw, err := readProtected(marker, int64(len(content)))
	current, statErr := os.Lstat(marker)
	if err != nil || statErr != nil || !bytes.Equal(raw, content) || !sameEntryObject(info, current) {
		return errors.New("pending copy marker changed")
	}
	if syscall.Unlink(marker) != nil || syncDir(root) != nil {
		return errors.New("pending copy marker removal unconfirmed")
	}
	return nil
}

// A same-size edit with preserved timestamps is invisible to the normal
// retention scan. Only reread the current seal, never the whole archive.
func (e backupEntry) recheckSeal(ctx context.Context, want FileDigest) error {
	after := inspectEntryFiles(e.Path)
	if !e.Verified || !e.Record.Encrypted || e.Record.Files[sealedFile] != want ||
		!after.Verified || len(e.files) != len(after.files) || !sameEntryObject(e.dir, after.dir) || !reflect.DeepEqual(e.Record, after.Record) {
		return errors.New("local entry changed during off-site copy")
	}
	// A changed mtime alone must not prevent detection of a bad digest.
	// Never mark an entry whose files were replaced by the hook.
	for i, f := range e.files {
		if f.name != after.files[i].name || !os.SameFile(f.info, after.files[i].info) {
			return errors.New("local file replaced during off-site copy")
		}
	}
	sum, n, err := hashProtectedContext(ctx, filepath.Join(e.Path, sealedFile))
	if err != nil || !after.unchanged(inspectEntryFiles(e.Path)) {
		return errors.New("local seal could not be verified after off-site copy")
	}
	if sum == want.SHA256 && n == want.Bytes {
		if !e.unchanged(after) {
			return errors.New("local file metadata changed during off-site copy")
		}
		return nil
	}
	// Preserve both files for investigation. The extra file makes the
	// entry foreign to future retention scans, including older readers.
	if err := createPrivateFile(filepath.Join(e.Path, "seal-mismatch"), []byte("local seal digest mismatch\n")); err != nil {
		return errors.New("local seal changed and its mismatch marker could not be confirmed")
	}
	return errors.New("local seal changed during off-site copy")
}

// sanitizeReason keeps only the fixed refusal text this package produces.
func sanitizeReason(err error) string {
	msg := err.Error()
	msg = strings.TrimPrefix(msg, ErrRefused.Error()+": ")
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return msg
}

func (s ScheduleRun) offsite(ctx context.Context, entry, name string, last *time.Time) (out OffsiteStatus) {
	out = OffsiteStatus{Configured: true, Result: "failed", LastSuccessAt: last}
	h := s.Config.Offsite
	started := time.Now()
	defer func() { out.Millis = time.Since(started).Milliseconds() }()
	if err := trustedPath(filepath.Dir(h.Command), true); err != nil {
		s.log("offsite_refused", map[string]any{"name": name, "reason": "hook directory is not trusted"})
		return out
	}
	if err := trustedPath(h.Command, false); err != nil {
		s.log("offsite_refused", map[string]any{"name": name, "reason": "hook is not a trusted executable"})
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.Command, entry)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "SHAPEBOX_BACKUP_ENTRY=" + entry, "SHAPEBOX_BACKUP_NAME=" + name,
		"SHAPEBOX_BACKUP_SEALED=" + filepath.Join(entry, sealedFile), "SHAPEBOX_BACKUP_RECORD=" + filepath.Join(entry, recordFile)}
	// The hook's output may name its destination or credentials; it is not
	// captured into the status or the journal. The hook logs on its own.
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	cmd.WaitDelay = 10 * time.Second
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		out.Result = "timed_out"
	case err == nil:
		now := s.now()
		out.Result, out.LastSuccessAt = "succeeded", &now
	case errors.As(err, &exit):
		out.ExitCode = exit.ExitCode()
	}
	s.log("offsite_"+out.Result, map[string]any{"name": name, "exit_code": out.ExitCode})
	return out
}

// backupEntry is one directory under the backup root.
type backupEntry struct {
	Name     string
	Path     string
	Verified bool
	Record   BackupRecord
	Bytes    int64
	Foreign  bool
	dir      os.FileInfo
	files    []entryFile
}

// scanEntries lists the entries of root, oldest name first. An entry with an
// unexpected owner, mode, file type or file name is foreign: it is counted
// but never deleted.
func scanEntries(root string) ([]backupEntry, error) {
	if err := guardBackupRoot(root); err != nil {
		return nil, err
	}
	dirents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []backupEntry
	for _, d := range dirents {
		if !entryName.MatchString(d.Name()) {
			continue
		}
		e := inspectEntry(filepath.Join(root, d.Name()))
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func inspectEntry(path string) backupEntry {
	e := inspectEntryFiles(path)
	if copyPending(path) {
		e.Foreign, e.Verified = true, false
	}
	return e
}

// Only the running hook's local recheck may look past its pending marker.
func inspectEntryFiles(path string) backupEntry {
	e := backupEntry{Name: filepath.Base(path), Path: path}
	e.dir, _ = os.Lstat(path)
	files, err := entryListing(path)
	e.Foreign = err != nil || e.dir == nil
	for _, f := range files {
		e.Bytes += f.size
	}
	if !e.Foreign {
		e.files = files
		e.Record, e.Verified, e.Foreign = readRecord(path, e.Name, files)
	}
	return e
}

func sameEntryObject(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Mode() == b.Mode() &&
		a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// Recheck the directory, every listed file and the verification decision.
// A private replacement can have the same size and even identical bytes.
func (e backupEntry) unchanged(current backupEntry) bool {
	if e.Name != current.Name || e.Foreign || current.Foreign || !sameEntryObject(e.dir, current.dir) || len(e.files) != len(current.files) ||
		e.Verified != current.Verified || !reflect.DeepEqual(e.Record, current.Record) {
		return false
	}
	for i, f := range current.files {
		if e.files[i].name != f.name || !sameEntryObject(e.files[i].info, f.info) {
			return false
		}
	}
	return true
}

type entryFile struct {
	name string
	size int64
	info os.FileInfo
}

// entryListing returns the entry's files; it fails for anything but a
// 0700 directory of the job's user holding only known protected files.
// Run the same protection check during ranking and before deletion.
func entryListing(path string) ([]entryFile, error) {
	st, err := os.Lstat(path)
	if err != nil || st.Mode() != os.ModeDir|0o700 {
		return nil, errors.New("entry is not a private directory")
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !ok || sys.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("entry has another owner")
	}
	d, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(maxEntryFiles + 1)
	d.Close()
	if err != nil && err != io.EOF {
		return nil, err
	}
	var out []entryFile
	var bad error
	if len(names) > maxEntryFiles {
		bad = errors.New("entry holds too many files")
	}
	sort.Strings(names)
	for _, n := range names {
		fi, err := os.Lstat(filepath.Join(path, n))
		if err != nil {
			bad = errors.New("entry file unavailable")
			continue
		}
		out = append(out, entryFile{n, fi.Size(), fi})
		if !entryFiles[n] || !fi.Mode().IsRegular() {
			bad = errors.New("entry holds an unexpected file")
			continue
		}
		// A size match alone can rank a file that restore refuses ahead
		// of the last usable backup. Check metadata without reading content.
		file, opened, err := openProtected(filepath.Join(path, n))
		if err != nil {
			bad = errors.New("entry holds an unprotected or unreadable file")
			continue
		}
		if file.Close() != nil || !os.SameFile(fi, opened) || fi.Size() != opened.Size() {
			bad = errors.New("entry file changed during listing")
		}
	}
	return out, bad
}

var recordID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// A record with incomplete or inconsistent restore evidence cannot rank
// ahead of another recovery point. Check the v1 writer's invariants without
// opening the dump or requiring a wrapping key during retention.
func (r BackupRecord) validForRetention(name string) bool {
	if r.Format != recordFormat || r.Name != name || r.CreatedAt.IsZero() || r.SnapshotAt.IsZero() ||
		r.VerifiedAt.IsZero() || !hex64.MatchString(r.ManifestSHA256) {
		return false
	}
	rc, inv := r.RestoreCheck, r.Inventory
	id, ok := strings.CutPrefix(rc.Database, "ac_backup_verify_")
	if !ok || !recordID.MatchString(id) || !rc.Dropped || rc.Millis < 0 ||
		inv.Tables <= 0 || inv.Rows < 0 || inv.Sequences < 0 || rc.Tables != inv.Tables || rc.Rows != inv.Rows {
		return false
	}
	validFile := func(n string) bool {
		d := r.Files[n]
		return d.Bytes > 0 && hex64.MatchString(d.SHA256)
	}
	if r.Encrypted {
		return recordID.MatchString(r.EncryptionKeyID) && len(r.Files) == 1 && validFile(sealedFile)
	}
	if r.EncryptionKeyID != "" || len(r.Files) != len(sealOrder) || r.Files[manifestFile].SHA256 != r.ManifestSHA256 {
		return false
	}
	for _, n := range sealOrder {
		if !validFile(n) {
			return false
		}
	}
	return true
}

// The v1 writer always emits these fields, even when zero or false.
// validForRetention rejects zero values for the other required fields.
// Check presence after strict decoding so null and missing fields cannot
// silently supply matching row counts or declare a plaintext backup.
func explicitRetentionEvidence(raw []byte) bool {
	var fields struct {
		Inventory struct {
			Rows      *int64 `json:"rows"`
			Sequences *int   `json:"sequences"`
		} `json:"inventory"`
		RestoreCheck struct {
			Rows   *int64 `json:"rows"`
			Millis *int64 `json:"duration_ms"`
		} `json:"restore_check"`
		Encrypted *bool `json:"encrypted"`
	}
	return jsonv2.Unmarshal(raw, &fields) == nil &&
		fields.Inventory.Rows != nil && fields.Inventory.Sequences != nil &&
		fields.RestoreCheck.Rows != nil && fields.RestoreCheck.Millis != nil &&
		fields.Encrypted != nil
}

// readRecord reports whether the entry's record makes it verified. A record
// that is present but cannot be read as a protected file or decoded as
// this job's verification record makes the entry foreign rather than
// incomplete: such an entry may well be a good backup that something outside
// the job touched, and incomplete entries are deleted.
func readRecord(dir, name string, files []entryFile) (r BackupRecord, verified, foreign bool) {
	sizes := map[string]int64{}
	for _, f := range files {
		sizes[f.name] = f.size
	}
	raw, err := readProtected(filepath.Join(dir, recordFile), 1<<20)
	if err != nil {
		_, present := sizes[recordFile]
		return r, false, present
	}
	if strictJSON(raw, &r) != nil || !r.validForRetention(name) || !explicitRetentionEvidence(raw) {
		return r, false, true
	}
	// Every file the record lists must still be there at its sealed size, and
	// nothing else but the record. Content digests are checked by
	// verify-backup / decrypt-backup, not on every scan.
	if len(sizes) != len(r.Files)+1 {
		return r, false, false
	}
	for n, d := range r.Files {
		if got, ok := sizes[n]; !ok || got != d.Bytes {
			return r, false, false
		}
	}
	return r, true, false
}

// maxSnapshotSkew is how far a record's snapshot time may lie ahead of the
// job's clock before retention stops trusting it for ranking.
const maxSnapshotSkew = 15 * time.Minute

type pruneAction struct {
	entry  backupEntry
	reason string
}

// planPrune decides what to delete. With includeVerified false (a failed
// run) only incomplete entries are considered. The newest verified entry is
// never planned for deletion, nor is any foreign entry, nor current: the entry
// this run just verified. "Newest" is ranked by the recorded database
// snapshot time, which a skewed database or host clock can misstate; the
// entry the run just took holds the latest data whatever its timestamp, so
// it is protected by name as well. A verified entry whose snapshot lies more
// than maxSnapshotSkew after now would otherwise rank newest for good, so
// every later backup would be pruned against it and the staleness alert
// would never fire. Such an entry is not ranked and never deleted; it is
// counted as future_dated, which raises the retention alert.
func planPrune(entries []backupEntry, p RetentionPolicy, includeVerified bool, current string, now time.Time) ([]pruneAction, RetentionStatus) {
	st := RetentionStatus{MaxBytes: p.MaxTotalBytes, Deleted: []DeletedEntry{}}
	var verified, incomplete []backupEntry
	for _, e := range entries {
		st.StoredBytes += e.Bytes
		switch {
		case e.Foreign:
			st.Foreign++
		case e.Verified && e.Record.SnapshotAt.After(now.Add(maxSnapshotSkew)):
			st.FutureDated++
		case e.Verified:
			verified = append(verified, e)
		default:
			incomplete = append(incomplete, e)
		}
	}
	st.Verified, st.Incomplete = len(verified)+st.FutureDated, len(incomplete)
	sort.SliceStable(verified, func(i, j int) bool {
		a, b := verified[i].Record.SnapshotAt, verified[j].Record.SnapshotAt
		if !a.Equal(b) {
			return a.After(b)
		}
		return verified[i].Name > verified[j].Name
	})
	keep, protected := map[string]bool{}, map[string]bool{}
	for _, e := range verified {
		if e.Name == current {
			keep[e.Name], protected[e.Name] = true, true
		}
	}
	var newest *backupEntry
	if len(verified) > 0 {
		newest = &verified[0]
		keep[newest.Name], protected[newest.Name] = true, true
		snap := newest.Record.SnapshotAt
		st.NewestVerified, st.NewestVerifiedSnapshotAt = newest.Name, &snap
	}
	days, weeks := map[string]bool{}, map[string]bool{}
	for _, e := range verified {
		t := e.Record.SnapshotAt.UTC()
		day := t.Format("2006-01-02")
		if !days[day] && len(days) < p.Daily {
			days[day] = true
			keep[e.Name] = true
		}
		y, w := t.ISOWeek()
		week := strconv.Itoa(y) + "-" + strconv.Itoa(w)
		if !weeks[week] && len(weeks) < p.Weekly {
			weeks[week] = true
			keep[e.Name] = true
		}
	}
	var actions []pruneAction
	remaining := st.StoredBytes
	plan := func(e backupEntry, reason string) {
		actions = append(actions, pruneAction{e, reason})
		remaining -= e.Bytes
	}
	if includeVerified {
		for i := len(verified) - 1; i >= 0; i-- {
			if !keep[verified[i].Name] {
				plan(verified[i], "retention")
			}
		}
	}
	// Incomplete entries older than the newest verified one are superseded;
	// newer ones are failed attempts since then, of which the newest
	// KeepFailedAttempts stay for diagnosis.
	var failed []backupEntry
	for _, e := range incomplete {
		if newest != nil && e.Name < newest.Name {
			plan(e, "superseded_incomplete")
		} else {
			failed = append(failed, e)
		}
	}
	for i := 0; i < len(failed)-p.KeepFailedAttempts; i++ {
		plan(failed[i], "failed_attempt_cap")
	}
	if includeVerified {
		for i := len(verified) - 1; i > 0 && remaining > p.MaxTotalBytes; i-- {
			if keep[verified[i].Name] && !protected[verified[i].Name] {
				plan(verified[i], "size_bound")
			}
		}
	}
	st.OverBound = remaining > p.MaxTotalBytes
	// Belt and braces: whatever the policy, the protected entries (newest
	// verified, this run's own) and foreign entries are never handed to
	// deleteEntry.
	kept := actions[:0]
	for _, a := range actions {
		if a.entry.Foreign || protected[a.entry.Name] || (current != "" && a.entry.Name == current) {
			continue
		}
		kept = append(kept, a)
	}
	return kept, st
}

// Sealed entries cannot be matched against the custodian's keys without
// opening them. Preserve every verified recovery point until the current
// verified backup is covered. Incomplete attempts still rotate normally.
func (s ScheduleRun) pruneRun(ok bool, current backupEntry, identity *KeyIdentityStatus) RetentionStatus {
	covered := s.Config.CustodyIdentityFile == "" || (identity != nil && identity.Result == KeyIdentityExported)
	return s.prune(ok && covered, current)
}

// Only the protected entry may represent its name in this inventory.
// Do not let a different, apparently valid copy mask a missing backup.
func matchProtectedEntry(entries []backupEntry, pin backupEntry) bool {
	for i, e := range entries {
		if e.Name == pin.Name {
			if pin.Verified && pin.unchanged(e) {
				return true
			}
			entries[i].Foreign, entries[i].Verified = true, false
			break
		}
	}
	return false
}

// prune applies at most MaxDeletionsPerRun planned deletions, logging each.
func (s ScheduleRun) prune(includeVerified bool, current backupEntry) RetentionStatus {
	p := s.Config.Retention
	entries, err := scanEntries(s.Config.BackupRoot)
	if err != nil {
		s.log("retention_refused", map[string]any{"reason": "backup root listing failed"})
		return RetentionStatus{MaxBytes: p.MaxTotalBytes, Deleted: []DeletedEntry{}, Refused: 1}
	}
	foundCurrent := current.Name == "" || matchProtectedEntry(entries, current)
	now := s.now()
	actions, st := planPrune(entries, p, includeVerified && foundCurrent, current.Name, now)
	if !foundCurrent {
		st.Refused++
		s.log("retention_refused", map[string]any{"name": current.Name, "reason": "current backup missing or changed"})
	}
	// Clock skew may make this run's entry different from the newest.
	// Keep both observations and never substitute a different entry.
	var protected []backupEntry
	for _, e := range entries {
		if e.Verified && (e.Name == current.Name || e.Name == st.NewestVerified) {
			protected = append(protected, e)
		}
	}
	if st.FutureDated > 0 {
		s.log("retention_future_snapshot", map[string]any{"count": st.FutureDated, "max_skew_seconds": int(maxSnapshotSkew.Seconds())})
	}
	changedProtected := func() string {
		for _, pin := range protected {
			if !pin.unchanged(inspectEntry(pin.Path)) {
				return pin.Name
			}
		}
		return ""
	}
	// Removing a record can succeed before removing its payload fails.
	// Stop the stale plan and inventory what remains for status only.
	stop := func(name, reason string, deferred int) RetentionStatus {
		s.log("retention_refused", map[string]any{"name": name, "reason": reason})
		fresh := RetentionStatus{MaxBytes: p.MaxTotalBytes}
		if latest, err := scanEntries(s.Config.BackupRoot); err == nil {
			for _, pin := range protected {
				matchProtectedEntry(latest, pin)
			}
			if !foundCurrent {
				matchProtectedEntry(latest, current)
			}
			_, fresh = planPrune(latest, p, false, current.Name, now)
		}
		fresh.Refused, fresh.Deferred, fresh.Deleted = st.Refused+1, deferred, st.Deleted
		if fresh.Deferred > 0 {
			s.log("retention_deferred", map[string]any{"count": fresh.Deferred, "reason": reason})
		}
		fresh.OverBound = fresh.StoredBytes > p.MaxTotalBytes
		return fresh
	}
	for i, a := range actions {
		if i >= p.MaxDeletionsPerRun {
			st.Deferred = len(actions) - i
			break
		}
		if a.entry.Verified && (len(protected) == 0 || changedProtected() != "") {
			return stop(a.entry.Name, "protected backup missing or changed", len(actions)-i-1)
		}
		if err := deleteEntry(a.entry); err != nil {
			return stop(a.entry.Name, err.Error(), len(actions)-i-1)
		}
		st.StoredBytes -= a.entry.Bytes
		st.Deleted = append(st.Deleted, DeletedEntry{a.entry.Name, a.reason, a.entry.Bytes})
		switch {
		case a.entry.Verified:
			st.Verified--
		default:
			st.Incomplete--
		}
		s.log("backup_deleted", map[string]any{"name": a.entry.Name, "reason": a.reason, "bytes": a.entry.Bytes})
	}
	// A protected copy may change during the last deletion, or after the
	// scan when there are no verified entries to delete.
	if name := changedProtected(); name != "" {
		return stop(name, "protected backup missing or changed", st.Deferred)
	}
	if st.Deferred > 0 {
		s.log("retention_deferred", map[string]any{"count": st.Deferred, "max_deletions_per_run": p.MaxDeletionsPerRun})
	}
	st.OverBound = st.StoredBytes > p.MaxTotalBytes
	return st
}

// Only unlink files. Tests replace this call to interrupt a deletion.
var removeEntryFile = syscall.Unlink

// deleteEntry removes one entry: the record first, so a partly deleted entry
// is never taken for verified, then only the known files, then the directory.
func deleteEntry(e backupEntry) error {
	current := inspectEntry(e.Path)
	if !e.unchanged(current) {
		return errors.New("backup entry changed after retention scan")
	}
	if err := guardBackupRoot(filepath.Dir(e.Path)); err != nil {
		return err
	}
	// Keep the directory and its bounded set of files open through
	// deletion so their inode numbers cannot be reused between checks.
	dir, err := os.Open(e.Path)
	if err != nil {
		return errors.New("backup directory unavailable before removal")
	}
	defer dir.Close()
	if info, err := dir.Stat(); err != nil || !sameEntryObject(e.dir, info) {
		return errors.New("backup directory changed before removal")
	}
	files := current.files
	for _, f := range files {
		pin, info, err := openProtected(filepath.Join(e.Path, f.name))
		if err != nil {
			return err
		}
		defer pin.Close()
		if !sameEntryObject(f.info, info) {
			return errors.New("backup file changed before removal")
		}
	}
	if !e.remainingFilesMatch(files) {
		return errors.New("backup entry changed while opening files")
	}
	// The listing is sorted by name. Move the record first while
	// preserving the order of the remaining files for each comparison.
	sort.SliceStable(files, func(i, j int) bool { return files[i].name == recordFile && files[j].name != recordFile })
	for i, f := range files {
		if i > 0 && !e.remainingFilesMatch(files[i:]) {
			return errors.New("backup entry changed during removal")
		}
		if err := removeEntryFile(filepath.Join(e.Path, f.name)); err != nil {
			return errors.New("entry file could not be removed")
		}
		if i == 0 && f.name == recordFile {
			if err := syncDir(e.Path); err != nil {
				return errors.New("entry directory sync failed")
			}
		}
	}
	if !e.remainingFilesMatch(nil) {
		return errors.New("backup directory changed during removal")
	}
	if err := syscall.Rmdir(e.Path); err != nil {
		return errors.New("entry directory could not be removed")
	}
	if err := syncDir(filepath.Dir(e.Path)); err != nil {
		return errors.New("backup root sync failed")
	}
	return nil
}

// Removing a child changes directory size and modification time. Check
// identity and protection again, and require every remaining file unchanged.
func (e backupEntry) remainingFilesMatch(want []entryFile) bool {
	if guardBackupRoot(filepath.Dir(e.Path)) != nil || copyPending(e.Path) {
		return false
	}
	got, err := entryListing(e.Path)
	if err != nil || len(got) != len(want) {
		return false
	}
	for i, f := range got {
		if f.name != want[i].name || !sameEntryObject(f.info, want[i].info) {
			return false
		}
	}
	dir, err := os.Lstat(e.Path)
	return err == nil && os.SameFile(e.dir, dir) && dir.Mode() == e.dir.Mode()
}

// writeStatus replaces status.json atomically.
func writeStatus(root string, st ScheduleStatus) error {
	if err := guardBackupRoot(root); err != nil {
		return err
	}
	tmp := filepath.Join(root, "."+statusFile+".tmp")
	if fi, err := os.Lstat(tmp); err == nil {
		if !fi.Mode().IsRegular() {
			return errors.New("stale status temporary is not a regular file")
		}
		os.Remove(tmp)
	}
	if err := createPrivateJSON(tmp, st); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(root, statusFile)); err != nil {
		return err
	}
	return syncDir(root)
}

// BackupMetrics renders a run's status as gauges for a textfile collector.
// The family set is fixed; TestBackupAlertRules checks the rules against it.
func BackupMetrics(st ScheduleStatus) *metrics.Registry {
	r := metrics.NewRegistry(64)
	b := func(v bool) float64 {
		if v {
			return 1
		}
		return 0
	}
	ts := func(t *time.Time) float64 {
		if t == nil || t.Unix() < 0 {
			return 0
		}
		// UnixNano wraps outside 1678–2262, including for valid JSON dates.
		return float64(t.Unix()) + float64(t.Nanosecond())/1e9
	}
	started := st.StartedAt
	for _, g := range []struct {
		name, help string
		v          float64
	}{
		{"shapebox_backup_last_run_timestamp_seconds", "Start time of the last scheduled control-plane backup run.", ts(&started)},
		{"shapebox_backup_last_run_success", "1 when the last run produced a verified backup, 0 when it failed.", b(st.Success)},
		{"shapebox_backup_last_run_duration_seconds", "Duration of the last run.", st.FinishedAt.Sub(st.StartedAt).Seconds()},
		{"shapebox_backup_last_verified_snapshot_timestamp_seconds", "Database snapshot time of the newest verified backup (0 when none): the recovery point.", ts(st.Retention.NewestVerifiedSnapshotAt)},
		{"shapebox_backup_verified_backups", "Verified backups kept under the backup root.", float64(st.Retention.Verified)},
		{"shapebox_backup_incomplete_backups", "Incomplete backup attempts kept under the backup root.", float64(st.Retention.Incomplete)},
		{"shapebox_backup_stored_bytes", "Bytes stored under the backup root's entries.", float64(st.Retention.StoredBytes)},
		{"shapebox_backup_max_stored_bytes", "Configured retention bound on stored bytes.", float64(st.Retention.MaxBytes)},
		{"shapebox_backup_last_run_deleted_backups", "Entries the last run's retention deleted.", float64(len(st.Retention.Deleted))},
		{"shapebox_backup_retention_incomplete", "1 when retention deferred or refused a deletion or found a foreign or future-dated entry.", b(st.Retention.Deferred > 0 || st.Retention.Refused > 0 || st.Retention.Foreign > 0 || st.Retention.FutureDated > 0)},
		{"shapebox_backup_offsite_configured", "1 when an off-site copy hook is configured.", b(st.Offsite.Configured)},
		{"shapebox_backup_offsite_last_success_timestamp_seconds", "Time of the last successful off-site copy (0 when none).", ts(st.Offsite.LastSuccessAt)},
		{"shapebox_backup_key_identity_check_configured", "1 when a custody identity file is configured for the key identity check.", b(st.KeyIdentity != nil)},
		{"shapebox_backup_key_identity_unexported", "1 when the last run's verified backup records authority keys the newest exported key bundle does not hold, or the custody identity could not be read.", b(st.KeyIdentity != nil && (st.KeyIdentity.Result == KeyIdentityUnexported || st.KeyIdentity.Result == KeyIdentityUnavailable))},
	} {
		r.MustGauge(metrics.Opts{Name: g.name, Help: g.help}).With().Set(g.v)
	}
	return r
}

// BackupMetricPrefix names every family the textfile carries.
const BackupMetricPrefix = "shapebox_backup_"

// BackupTextfile renders only the backup families. The registry's own
// series-accounting families are left out: a textfile collector merges every
// textfile on the host, and those names are not unique to this job.
func BackupTextfile(st ScheduleStatus) ([]byte, error) {
	var all bytes.Buffer
	if _, err := BackupMetrics(st).WriteTo(&all); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, line := range strings.SplitAfter(all.String(), "\n") {
		name := strings.TrimPrefix(strings.TrimPrefix(line, "# HELP "), "# TYPE ")
		if strings.HasPrefix(name, BackupMetricPrefix) {
			out.WriteString(line)
		}
	}
	return out.Bytes(), nil
}

// writeTextfile atomically replaces a Prometheus textfile (mode 0644; the
// values are not secret) in a directory not writable by others.
func writeTextfile(path string, st ScheduleStatus) error {
	dir := filepath.Dir(path)
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 {
		return errors.New("textfile directory must exist and not be group/world writable")
	}
	if sys, ok := fi.Sys().(*syscall.Stat_t); !ok || (sys.Uid != 0 && sys.Uid != uint32(os.Geteuid())) {
		return errors.New("textfile directory must be owned by root or the job user")
	}
	text, err := BackupTextfile(st)
	if err != nil {
		return errors.New("metrics rendering failed")
	}
	tmp := filepath.Join(dir, "."+filepath.Base(path)+"."+strconv.Itoa(os.Getpid())+".tmp")
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return errors.New("textfile temporary could not be created")
	}
	_, err = f.Write(text)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return errors.New("textfile could not be replaced")
	}
	return syncDir(dir)
}
