// d03-cp-observe reads the retained d03 control-plane schema in one read-only
// transaction and binds what it finds to the validated typed receipts. It never
// writes to the database, starts a service, or authenticates a CP response, and
// its output grants no mutation authority. It runs as root on the lab host.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	retainedSchema   = "node_smoke_614ebe8acf34"
	retainedDatabase = "agents_cloud_test"
	observationScope = "failed_d03_cp_readonly_observation"
	receiptsScope    = "failed_d03_typed_receipts"
	maxDSNBytes      = 4 << 10
	maxReceiptsBytes = 64 << 10
	maxRowBytes      = 4 << 20
)

// pins are the failed-run selectors; production always uses d03. They equal the
// failed-network-terminal validator's pins and the planner's PINS.
type pins struct{ Resume, Checkpoint, Start, PeerOriginal, PeerCommand string }

var d03 = pins{"b06461c93e1c8b27d5e69da2dc46b7c3", "2e508772ddd7aca23775e6485bb725ac", "57a8ea4e208c50ef49133fb5d66a1c73", "5a393fc9b4f83e409cb76a8d6f4d8746", "64b5978f02251d7d20c733cc9a20271b45054f0a2e90e6cd4065984085b9ad4e"}

// d03Boot and d03Checkpoints repeat the validator's failed-run chain checks.
const (
	d03Boot        = "d7a1d856-0f6c-4926-9782-064907e41b68"
	d03Checkpoints = 13
)

var (
	schemaPattern = regexp.MustCompile(`^node_smoke_[0-9a-f]{12}$`)
	id32          = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex64         = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// receipts is the exact stdout of the reviewed failed-network-terminal validator.
type receipts struct {
	Version                 int       `json:"version"`
	Scope                   string    `json:"scope"`
	ResumeOperationID       string    `json:"resume_operation_id"`
	CheckpointID            string    `json:"checkpoint_id"`
	StartOperationID        string    `json:"start_operation_id"`
	PeerOriginalOperationID string    `json:"peer_original_operation_id"`
	PeerCommandSHA256       string    `json:"peer_command_sha256"`
	CleanupOperationID      string    `json:"cleanup_operation_id"`
	CleanupSHA256           string    `json:"cleanup_sha256"`
	RecoverySHA256          string    `json:"recovery_sha256"`
	DisposalSHA256          string    `json:"disposal_sha256"`
	PeerDeleteOperationID   string    `json:"peer_delete_operation_id"`
	PeerDeleteSHA256        string    `json:"peer_delete_sha256"`
	CleanupCompletedAt      time.Time `json:"cleanup_completed_at"`
	PeerDeletedAt           time.Time `json:"peer_deleted_at"`
}

type cleanupRow struct {
	OperationID       string          `json:"operation_id"`
	ResumeOperationID string          `json:"resume_operation_id"`
	CheckpointID      string          `json:"checkpoint_id"`
	Status            string          `json:"status"`
	Completed         bool            `json:"completed"`
	Result            json.RawMessage `json:"result"`
}

type deletionRow struct {
	MachineID         string          `json:"machine_id"`
	OperationID       string          `json:"operation_id"`
	CreateOperationID string          `json:"create_operation_id"`
	Status            string          `json:"status"`
	Completed         bool            `json:"completed"`
	ReceiptSHA256     *string         `json:"receipt_sha256"`
	RuntimeReceipt    json.RawMessage `json:"runtime_receipt"`
}

type machineRow struct {
	ID                  string `json:"id"`
	CurrentOperationID  string `json:"current_operation_id"`
	DesiredState        string `json:"desired_state"`
	ObservedState       string `json:"observed_state"`
	ReservationReleased *bool  `json:"reservation_released"`
	ComputeReleased     *bool  `json:"compute_released"`
	CheckpointsActive   int64  `json:"checkpoints_not_retired"`
}

// snapshot is the retained observation. Its bytes are what observation_sha256 binds.
type snapshot struct {
	Version                          int          `json:"version"`
	Scope                            string       `json:"scope"`
	Schema                           string       `json:"schema"`
	Database                         string       `json:"database"`
	ObservedAt                       string       `json:"observed_at"`
	TransactionReadOnly              string       `json:"transaction_read_only"`
	TransactionIsolation             string       `json:"transaction_isolation"`
	InRecovery                       bool         `json:"in_recovery"`
	ReceiptsSHA256                   string       `json:"receipts_sha256"`
	Cleanup                          *cleanupRow  `json:"cleanup"`
	PeerDeletion                     *deletionRow `json:"peer_deletion"`
	CheckpointMachineID              *string      `json:"checkpoint_machine_id"`
	Machines                         []machineRow `json:"machines"`
	UnreleasedMachineReservations    int64        `json:"unreleased_machine_reservations"`
	UnreleasedCheckpointReservations int64        `json:"unreleased_checkpoint_reservations"`
	NonDeletedMachines               int64        `json:"non_deleted_machines"`
}

// acceptance is exactly the planner's cp_acceptance object.
type acceptance struct {
	ObservationSHA256        string `json:"observation_sha256"`
	CleanupOperationID       string `json:"cleanup_operation_id"`
	CleanupSHA256            string `json:"cleanup_sha256"`
	PeerDeleteOperationID    string `json:"peer_delete_operation_id"`
	PeerDeleteSHA256         string `json:"peer_delete_sha256"`
	PrimaryDeleted           bool   `json:"primary_deleted"`
	PeerDeleted              bool   `json:"peer_deleted"`
	RemainingMachineHolds    int64  `json:"remaining_machine_holds"`
	RemainingCheckpointHolds int64  `json:"remaining_checkpoint_holds"`
}

// observationSQL is a source constant. Only the schema name, which is checked
// against schemaPattern, is substituted; selectors are bound parameters.
const observationSQL = `SELECT json_build_object(
 'observed_at', to_char(transaction_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
 'database', current_database(),
 'transaction_read_only', current_setting('transaction_read_only'),
 'transaction_isolation', current_setting('transaction_isolation'),
 'in_recovery', pg_is_in_recovery(),
 'cleanup', (SELECT json_build_object('operation_id',c.operation_id,'resume_operation_id',c.resume_operation_id,'checkpoint_id',c.checkpoint_id,'status',o.status,'completed',c.completed_at IS NOT NULL,'result',c.result)
   FROM %[1]s.checkpoint_ordinary_resume_cleanups c JOIN %[1]s.operations o ON o.id=c.operation_id WHERE c.operation_id=$1::text),
 'peer_deletion', (SELECT json_build_object('machine_id',d.machine_id,'operation_id',d.operation_id,'create_operation_id',d.create_operation_id,'status',o.status,'completed',d.completed_at IS NOT NULL,'receipt_sha256',encode(d.receipt_sha256,'hex'),'runtime_receipt',d.runtime_receipt)
   FROM %[1]s.machine_deletions d JOIN %[1]s.operations o ON o.id=d.operation_id WHERE d.operation_id=$2::text),
 'checkpoint_machine_id', (SELECT machine_id FROM %[1]s.machine_checkpoints WHERE id=$3::text),
 'machines', COALESCE((SELECT json_agg(json_build_object('id',m.id,'current_operation_id',m.current_operation_id,'desired_state',m.desired_state,'observed_state',m.observed_state,
     'reservation_released',(SELECT r.released_at IS NOT NULL FROM %[1]s.machine_reservations r WHERE r.machine_id=m.id),
     'compute_released',(SELECT r.compute_released_at IS NOT NULL FROM %[1]s.machine_reservations r WHERE r.machine_id=m.id),
     'checkpoints_not_retired',(SELECT count(*) FROM %[1]s.machine_checkpoints k WHERE k.machine_id=m.id AND k.state<>'retired')) ORDER BY m.id)
   FROM %[1]s.machines m WHERE m.current_operation_id=$4::text
     OR m.id=(SELECT machine_id FROM %[1]s.machine_deletions WHERE operation_id=$2::text)
     OR m.id=(SELECT machine_id FROM %[1]s.machine_checkpoints WHERE id=$3::text)),'[]'::json),
 'unreleased_machine_reservations', (SELECT count(*) FROM %[1]s.machine_reservations WHERE released_at IS NULL),
 'unreleased_checkpoint_reservations', (SELECT count(*) FROM %[1]s.machine_checkpoint_reservations WHERE released_at IS NULL),
 'non_deleted_machines', (SELECT count(*) FROM %[1]s.machines WHERE observed_state<>'deleted')
)::text`

var readOnlyOptions = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}

// beginReadOnly opens the only transaction this tool uses and proves it is read-only.
func beginReadOnly(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	tx, err := db.BeginTx(ctx, readOnlyOptions)
	if err != nil {
		return nil, errors.New("begin read-only transaction")
	}
	for _, q := range []string{`SET LOCAL search_path='pg_catalog'`, `SET LOCAL statement_timeout='10s'`, `SET LOCAL lock_timeout='1s'`, `SET LOCAL idle_in_transaction_session_timeout='15s'`} {
		if _, err = tx.ExecContext(ctx, q); err != nil {
			tx.Rollback()
			return nil, errors.New("configure read-only transaction")
		}
	}
	var mode string
	if err = tx.QueryRowContext(ctx, `SELECT current_setting('transaction_read_only')`).Scan(&mode); err != nil || mode != "on" {
		tx.Rollback()
		return nil, errors.New("transaction is not read-only")
	}
	return tx, nil
}

// query never commits: the transaction is always rolled back.
func query(ctx context.Context, db *sql.DB, schema string, p pins, r receipts) (snapshot, error) {
	var s snapshot
	if !schemaPattern.MatchString(schema) {
		return s, errors.New("invalid owned schema")
	}
	tx, err := beginReadOnly(ctx, db)
	if err != nil {
		return s, err
	}
	defer tx.Rollback()
	var raw string
	if err = tx.QueryRowContext(ctx, fmt.Sprintf(observationSQL, schema), r.CleanupOperationID, r.PeerDeleteOperationID, p.Checkpoint, p.Resume).Scan(&raw); err != nil {
		return s, errors.New("observation query failed")
	}
	if len(raw) > maxRowBytes {
		return s, errors.New("observation exceeds bound")
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&s); err != nil {
		return s, errors.New("observation shape")
	}
	s.Version, s.Scope, s.Schema = 1, observationScope, schema
	return s, tx.Rollback()
}

func sum(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

func validReceipts(r receipts, p pins) error {
	if r.Version != 1 || r.Scope != receiptsScope || r.ResumeOperationID != p.Resume || r.CheckpointID != p.Checkpoint || r.StartOperationID != p.Start || r.PeerOriginalOperationID != p.PeerOriginal || r.PeerCommandSHA256 != p.PeerCommand {
		return errors.New("receipts are not the failed d03 selectors")
	}
	for _, v := range []string{r.StartOperationID, r.CleanupOperationID, r.PeerDeleteOperationID} {
		if !id32.MatchString(v) {
			return errors.New("receipt operation id")
		}
	}
	for _, v := range []string{r.PeerCommandSHA256, r.CleanupSHA256, r.RecoverySHA256, r.DisposalSHA256, r.PeerDeleteSHA256} {
		if !hex64.MatchString(v) {
			return errors.New("receipt digest")
		}
	}
	if r.CleanupCompletedAt.IsZero() || r.PeerDeletedAt.IsZero() {
		return errors.New("receipt time")
	}
	return nil
}

func deleted(m machineRow) bool {
	return m.DesiredState == "deleted" && m.ObservedState == "deleted" && m.ReservationReleased != nil && *m.ReservationReleased && m.ComputeReleased != nil && *m.ComputeReleased && m.CheckpointsActive == 0
}

// evaluate is pure: it accepts only an exact, complete, zero-hold CP state.
func evaluate(s snapshot, observation []byte, r receipts, p pins) (acceptance, error) {
	var a acceptance
	if err := validReceipts(r, p); err != nil {
		return a, err
	}
	if s.Version != 1 || s.Scope != observationScope || !schemaPattern.MatchString(s.Schema) || s.TransactionReadOnly != "on" || s.TransactionIsolation != "repeatable read" || s.ObservedAt == "" {
		return a, errors.New("observation was not a read-only repeatable-read snapshot")
	}
	if _, err := time.Parse(time.RFC3339Nano, s.ObservedAt); err != nil {
		return a, errors.New("observation time")
	}
	c := s.Cleanup
	if c == nil || c.OperationID != r.CleanupOperationID || c.ResumeOperationID != p.Resume || c.CheckpointID != p.Checkpoint || c.Status != "succeeded" || !c.Completed {
		return a, errors.New("cleanup not completed for the d03 selectors")
	}
	var result hostruntime.OrdinaryResumeCleanupResult
	if json.Unmarshal(c.Result, &result) != nil || result.Command.OperationID != r.CleanupOperationID || result.SHA256() == "" || result.SHA256() != r.CleanupSHA256 {
		return a, errors.New("stored cleanup result does not match typed receipt")
	}
	if result.Command.Disposal.SHA256() != r.DisposalSHA256 || result.Command.Disposal.Command.Recovery.SHA256() != r.RecoverySHA256 {
		return a, errors.New("stored cleanup chain does not match typed receipt")
	}
	// The receipts file is not authenticated; bind the stored chain to the pins directly.
	cmd := result.Command
	resume := cmd.Disposal.Command.Recovery.Command.Resume
	if resume.Identity.OperationID != p.Resume || resume.Manifest.CheckpointID != p.Checkpoint || cmd.StartOperationID != p.Start || !result.CompletedAt.Equal(r.CleanupCompletedAt) {
		return a, errors.New("stored cleanup chain is not the failed d03 run")
	}
	if p == d03 && (len(cmd.Checkpoints) != d03Checkpoints || cmd.Disposal.Command.Recovery.Command.Prepared.BootID != d03Boot) {
		return a, errors.New("stored cleanup chain is not the failed d03 run")
	}
	d := s.PeerDeletion
	if d == nil || d.OperationID != r.PeerDeleteOperationID || d.CreateOperationID != p.PeerOriginal || d.Status != "succeeded" || !d.Completed || d.ReceiptSHA256 == nil || *d.ReceiptSHA256 != r.PeerDeleteSHA256 {
		return a, errors.New("peer deletion not completed for the d03 selectors")
	}
	var peer hostruntime.DeleteReceipt
	if json.Unmarshal(d.RuntimeReceipt, &peer) != nil || !peer.Valid() || peer.DeleteOperationID != r.PeerDeleteOperationID || peer.OriginalOperationID != p.PeerOriginal || peer.CommandSHA256 != p.PeerCommand || !peer.DeletedAt.Equal(r.PeerDeletedAt) {
		return a, errors.New("stored peer receipt invalid")
	}
	if encoded, _ := json.Marshal(peer); sum(encoded) != *d.ReceiptSHA256 {
		return a, errors.New("stored peer receipt digest mismatch")
	}
	if s.CheckpointMachineID == nil || *s.CheckpointMachineID == d.MachineID {
		return a, errors.New("primary and peer machines are not distinct")
	}
	var primary, peerMachine *machineRow
	for i := range s.Machines {
		m := &s.Machines[i]
		switch m.ID {
		case *s.CheckpointMachineID:
			primary = m
		case d.MachineID:
			peerMachine = m
		default:
			return a, errors.New("unexpected machine bound to d03 selectors")
		}
	}
	if primary == nil || peerMachine == nil || primary.CurrentOperationID != p.Resume || len(s.Machines) != 2 {
		return a, errors.New("primary or peer machine missing")
	}
	if !deleted(*primary) || !deleted(*peerMachine) {
		return a, errors.New("primary or peer not deleted and released")
	}
	if s.UnreleasedMachineReservations != 0 || s.UnreleasedCheckpointReservations != 0 {
		return a, errors.New("holds remain")
	}
	return acceptance{ObservationSHA256: sum(observation), CleanupOperationID: r.CleanupOperationID, CleanupSHA256: r.CleanupSHA256, PeerDeleteOperationID: r.PeerDeleteOperationID, PeerDeleteSHA256: r.PeerDeleteSHA256, PrimaryDeleted: true, PeerDeleted: true}, nil
}

// privateInput reads an owner-only, single-link regular file through one descriptor.
func privateInput(path string, bound int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("absolute clean input path required")
	}
	if err := ancestry(filepath.Dir(path)); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("open private input")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return nil, errors.New("stat private input")
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || int(st.Uid) != os.Geteuid() || st.Nlink != 1 || (before.Mode().Perm() != 0o600 && before.Mode().Perm() != 0o400) || before.Size() <= 0 || before.Size() > bound {
		return nil, errors.New("unsafe private input")
	}
	raw, err := io.ReadAll(io.LimitReader(f, bound+1))
	if err != nil || int64(len(raw)) != before.Size() {
		return nil, errors.New("private input changed")
	}
	after, err := f.Stat()
	if err != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) || after.Sys().(*syscall.Stat_t).Ino != st.Ino {
		return nil, errors.New("private input changed")
	}
	return raw, nil
}

// ancestry is replaced only by tests that run in shared temporary directories.
var ancestry = protectedAncestry

// protectedAncestry requires every ancestor to be a real directory owned by the
// caller or root and not writable by group or others.
func protectedAncestry(dir string) error {
	for p := dir; ; p = filepath.Dir(p) {
		var st syscall.Stat_t
		if syscall.Lstat(p, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) || st.Mode&0o022 != 0 {
			return errors.New("unsafe directory ancestry")
		}
		if p == "/" {
			return nil
		}
	}
}

func strictReceipts(raw []byte) (receipts, error) {
	var r receipts
	if err := uniqueKeys(raw); err != nil {
		return r, err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 15 {
		return r, errors.New("receipts field set")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&r) != nil || dec.Decode(new(any)) != io.EOF {
		return r, errors.New("receipts shape")
	}
	return r, nil
}

func uniqueKeys(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		t, e := d.Token()
		if e != nil {
			return e
		}
		v, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		if v == '{' {
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return e
				}
				s, ok := k.(string)
				if !ok || seen[s] {
					return errors.New("duplicate key")
				}
				seen[s] = true
				if e = walk(); e != nil {
					return e
				}
			}
		} else if v == '[' {
			for d.More() {
				if e = walk(); e != nil {
					return e
				}
			}
		}
		_, e = d.Token()
		return e
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing input")
	}
	return nil
}

// connect accepts only the retained loopback database, with no fallbacks.
func connect(dsn []byte) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(string(bytes.TrimSpace(dsn)))
	if err != nil || cfg.Host != "127.0.0.1" || cfg.Port != 5432 || cfg.Database != retainedDatabase || len(cfg.Fallbacks) != 0 {
		return nil, errors.New("wrong retained database endpoint")
	}
	cfg.ConnectTimeout = 5 * time.Second
	cfg.RuntimeParams["application_name"] = "d03-cp-observe"
	cfg.RuntimeParams["default_transaction_read_only"] = "on"
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(1)
	return db, nil
}

func writeExclusive(dir, name string, raw []byte) error {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o400)
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func run(ctx context.Context, dsnFile, receiptsFile, outputDir string, stdout io.Writer) error {
	if !filepath.IsAbs(outputDir) || filepath.Clean(outputDir) != outputDir {
		return errors.New("absolute clean output directory required")
	}
	if err := ancestry(filepath.Dir(outputDir)); err != nil {
		return err
	}
	receiptRaw, err := privateInput(receiptsFile, maxReceiptsBytes)
	if err != nil {
		return err
	}
	r, err := strictReceipts(receiptRaw)
	if err != nil {
		return err
	}
	if err = validReceipts(r, d03); err != nil {
		return err
	}
	dsn, err := privateInput(dsnFile, maxDSNBytes)
	if err != nil {
		return err
	}
	db, err := connect(dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	s, err := query(ctx, db, retainedSchema, d03, r)
	if err != nil {
		return err
	}
	if s.Database != retainedDatabase {
		return errors.New("wrong database")
	}
	s.ReceiptsSHA256 = sum(receiptRaw)
	observation, err := json.Marshal(s)
	if err != nil {
		return err
	}
	observation = append(observation, '\n')
	// The observation is retained even when it is rejected, for review.
	if err = os.Mkdir(outputDir, 0o700); err != nil {
		return errors.New("output directory must not exist")
	}
	if err = writeExclusive(outputDir, "cp-observation.json", observation); err != nil {
		return err
	}
	a, evalErr := evaluate(s, observation, r, d03)
	if evalErr == nil {
		raw, _ := json.Marshal(a)
		if err = writeExclusive(outputDir, "cp-acceptance.json", append(raw, '\n')); err != nil {
			return err
		}
	}
	if err = syncDir(outputDir); err != nil {
		return err
	}
	summary, _ := json.Marshal(map[string]any{"accepted": evalErr == nil, "execution_allowed": false, "observed_at": s.ObservedAt, "observation_sha256": sum(observation)})
	fmt.Fprintln(stdout, string(summary))
	return evalErr
}

func main() {
	dsn := flag.String("database-url-file", "", "private file holding the retained database URL")
	receiptsPath := flag.String("typed-receipts", "", "private file holding the failed-network-terminal output")
	output := flag.String("output-dir", "", "new directory for the observation and acceptance")
	flag.Parse()
	if os.Geteuid() != 0 || *dsn == "" || *receiptsPath == "" || *output == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: root; --database-url-file --typed-receipts --output-dir")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := run(ctx, *dsn, *receiptsPath, *output, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "d03 CP observation rejected:", err)
		os.Exit(1)
	}
}
