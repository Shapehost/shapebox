package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/config"
)

const auditVerifyUsage = "usage: shapebox audit verify (--config FILE | --database-url-file FILE) [--from-seq N] [--allow-writer] [--timeout D]"

// errAuditVerifyFailed is a verification that ran and found the chain
// broken. shapebox exits 4 for it (design §3.6); usage and I/O errors exit 1.
var errAuditVerifyFailed = errors.New("audit chain verification failed")

// The original verify command remains hash-only. Detached evidence uses a separate report.
func auditCommand(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "review-restored-source" {
		return auditReviewRestoredSource(args[1:], out)
	}
	if len(args) > 0 && args[0] == "review-retained" {
		return auditReviewRetained(args[1:], out)
	}
	if len(args) > 0 && args[0] == "verify-checkpoints" {
		return auditVerifyCheckpoints(args[1:], out)
	}
	if len(args) > 0 && args[0] == "check-retention" {
		return auditCheckRetention(args[1:], out)
	}
	if len(args) > 0 && args[0] == "verify-receipt" {
		return auditVerifyReceipt(args[1:], out)
	}
	if len(args) == 0 || args[0] != "verify" {
		return errors.New(auditVerifyUsage)
	}
	flags := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	settings := flags.String("config", "", "control-plane configuration file (its database_url_file is used)")
	urlFile := flags.String("database-url-file", "", "private file holding a read-only database URL")
	from := flags.Int64("from-seq", 1, "first seq to verify; its prev_hash is taken as given")
	allowWriter := flags.Bool("allow-writer", false, "verify with a role that can write the audit tables")
	timeout := flags.Duration("timeout", 10*time.Minute, "overall time limit")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || (*settings == "") == (*urlFile == "") || *from < 1 || *timeout <= 0 {
		return errors.New(auditVerifyUsage)
	}
	path := *urlFile
	if *settings != "" {
		c, err := config.Load(*settings)
		if err != nil {
			return fmt.Errorf("invalid control-plane configuration: %w", err)
		}
		path = c.DatabaseURLFile
	}
	db, err := auditDB(path)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	receipt, err := audit.VerifyDatabase(ctx, db, *from, *allowWriter)
	if errors.Is(err, audit.ErrWriterRole) {
		return errors.New("refusing to verify with a role that can write audit tables; use a read-only role or --allow-writer")
	}
	var beyond *audit.FromSeqBeyondHeadError
	if errors.As(err, &beyond) {
		return fmt.Errorf("--from-seq %d is beyond the audit chain head (seq %d); nothing to verify. If %d is last_seq+1 of an earlier receipt, rows after seq %d are gone: keep the database as it is and treat it as a security incident", beyond.FromSeq, beyond.HeadSeq, beyond.FromSeq, beyond.HeadSeq)
	}
	if err != nil {
		return errors.New("audit verification could not read the chain")
	}
	digest, err := audit.Digest(receipt)
	if err != nil {
		return err
	}
	return writeAuditReceipt(out, receipt, digest)
}

func auditVerifyReceipt(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("audit verify-receipt", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("receipt", "", "absolute path to the saved audit verify output")
	expected := flags.String("sha256", "", "separately retained receipt SHA-256")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *path == "" || *expected == "" {
		return errors.New("usage: shapebox audit verify-receipt --receipt FILE --sha256 DIGEST")
	}
	raw, err := readOwnedFile(*path, audit.MaxReceiptBytes, errors.New("audit receipt file unreadable or invalid"))
	if err != nil {
		return err
	}
	r, err := audit.CheckReceiptFile(raw, *expected)
	if err != nil {
		return err
	}
	return writeAuditReceipt(out, r, *expected)
}

func writeAuditReceipt(out io.Writer, receipt audit.Receipt, digest string) error {
	b, err := json.Marshal(audit.ReceiptFile{Receipt: receipt, SHA256: digest})
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintln(out, string(b)); err != nil {
		return err
	}
	if receipt.Result == audit.ResultFail {
		return errAuditVerifyFailed
	}
	return nil
}

func auditDB(path string) (*sql.DB, error) {
	secret, err := config.ReadSecret(path)
	if err != nil {
		return nil, errors.New("database URL file unreadable")
	}
	dsn := strings.TrimSpace(string(secret))
	clear(secret)
	if dsn == "" {
		return nil, errors.New("empty database URL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, errors.New("invalid database URL")
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func auditCheckRetention(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("audit check-retention", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var path string
	flags.Func("database-url-file", "private file holding a read-only database URL", func(value string) error {
		if value == "" || path != "" {
			return errors.New("invalid database path")
		}
		path = value
		return nil
	})
	timeout := auditTimeout(flags)
	candidate := auditSwitch(flags, "checkpoint-candidate")
	var window time.Duration
	flags.Func("warn-within", "warn about upcoming audit deadlines", func(value string) error {
		d, err := time.ParseDuration(value)
		if err != nil || window != 0 || !audit.ValidWarningWindow(d) {
			return errors.New("invalid warning window")
		}
		window = d
		return nil
	})
	if flags.Parse(args) != nil || flags.NArg() != 0 || path == "" || *timeout <= 0 {
		return errors.New("usage: shapebox audit check-retention --database-url-file FILE [--timeout D] [--checkpoint-candidate] [--warn-within D]")
	}
	db, err := auditDB(path)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var report audit.RetentionWarning
	if window > 0 {
		report, err = audit.ReviewRetentionWarning(ctx, db, window)
	} else {
		report.RetentionReview, err = audit.ReviewRetention(ctx, db)
	}
	switch {
	case errors.Is(err, audit.ErrWriterRole):
		return errors.New("audit retention check requires a read-only audit role")
	case errors.Is(err, audit.ErrBrokenChain):
		return errAuditVerifyFailed
	case err != nil:
		return errors.New("audit retention check could not read the chain")
	}
	var output any = report.RetentionReport
	if !*candidate {
		report.Candidate = nil
	}
	if window > 0 {
		output = report
	} else if *candidate {
		output = report.RetentionReview
	}
	if err = json.NewEncoder(out).Encode(output); err != nil {
		return err
	}
	if report.Expired != 0 || report.Future != 0 || report.DueSoon != 0 {
		return errors.New("audit timestamps require review")
	}
	return nil
}
