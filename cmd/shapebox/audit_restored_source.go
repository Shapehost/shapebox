package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

const restoredSourceUsage = "usage: shapebox audit review-restored-source --database-url-file FILE --installation-id HEX --public-key HEX --checkpoints FILE --sha256 HEX --backup-checkpoint FILE --backup-sha256 HEX [--timeout D]"

type restoredSourceReport struct {
	Result         string `json:"result"`
	Installation   string `json:"installation_id"`
	InitialKeyID   string `json:"initial_key_id"`
	Digest         string `json:"checkpoints_sha256"`
	BackupDigest   string `json:"backup_sha256"`
	MACChecked     bool   `json:"mac_checked"`
	BackupSeq      int64  `json:"backup_seq"`
	LostWithSource struct {
		Count    int   `json:"count"`
		FirstSeq int64 `json:"first_seq"`
		LastSeq  int64 `json:"last_seq"`
	} `json:"lost_with_source"`
	Retention audit.RetentionReport `json:"retention"`
}

// Review only the restored source epoch before its first new event. The
// operator must independently associate the backup pin with the manifest.
// Never infer that checkpoint from the database or truncate the history.
func auditReviewRestoredSource(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("audit review-restored-source", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	usage := errors.New(restoredSourceUsage)
	var database, path, backupPath string
	var id, key, pin, backupPin [32]byte
	auditEvidenceFlags(flags, usage,
		map[string]*string{"database-url-file": &database, "checkpoints": &path, "backup-checkpoint": &backupPath},
		map[string]*[32]byte{"installation-id": &id, "public-key": &key, "sha256": &pin, "backup-sha256": &backupPin},
	)
	var timeout time.Duration
	flags.Func("timeout", "", func(value string) error {
		d, err := time.ParseDuration(value)
		if err != nil || d <= 0 || timeout != 0 {
			return usage
		}
		timeout = d
		return nil
	})
	if flags.Parse(args) != nil || flags.NArg() != 0 || path == backupPath || database == "" || path == "" || backupPath == "" ||
		id == [32]byte{} || key == [32]byte{} || pin == [32]byte{} || backupPin == [32]byte{} {
		return usage
	}
	if timeout == 0 {
		timeout = 10 * time.Minute
	}

	read := func(filename string, digest [32]byte, limit int64, invalid error) ([]audit.SignedCheckpoint, error) {
		raw, err := readOwnedFileBounds(filename, 1, limit, 0077, invalid)
		if err != nil || sha256.Sum256(raw) != digest {
			return nil, invalid
		}
		records, err := audit.ParseCheckpoints(raw, id)
		if err != nil {
			return nil, invalid
		}
		return records, nil
	}
	// One maximum-length checkpoint line plus an optional CRLF.
	badBackup := errors.New("expected one private backup checkpoint matching the independent digest and installation")
	backup, err := read(backupPath, backupPin, 4096+2, badBackup)
	if err != nil || len(backup) != 1 {
		return badBackup
	}
	history, err := read(path, pin, audit.MaxCheckpointBytes, errors.New("invalid or unpinned source checkpoint history"))
	if err != nil {
		return err
	}
	db, err := auditDB(database)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	review, err := audit.ReviewRestoredSourceRetention(ctx, db, id, key, history, backup[0])
	var rejected *audit.CheckpointError
	switch {
	case errors.As(err, &rejected), errors.Is(err, audit.ErrBrokenChain):
		return errAuditVerifyFailed
	case errors.Is(err, audit.ErrWriterRole):
		return errors.New("restored source review requires a read-only audit role")
	case err != nil:
		return errors.New("restored source review could not read the chain")
	}
	fingerprint := sha256.Sum256(key[:])
	report := restoredSourceReport{
		Result: audit.ResultPass, Installation: hex.EncodeToString(id[:]), InitialKeyID: hex.EncodeToString(fingerprint[:]),
		Digest: hex.EncodeToString(pin[:]), BackupDigest: hex.EncodeToString(backupPin[:]),
		BackupSeq: review.BackupSeq, Retention: review.RetentionReport,
	}
	report.LostWithSource.Count = review.LostWithSource.Count
	report.LostWithSource.FirstSeq = review.LostWithSource.FirstSeq
	report.LostWithSource.LastSeq = review.LostWithSource.LastSeq
	return json.NewEncoder(out).Encode(report)
}
