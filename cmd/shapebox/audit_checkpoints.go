package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"math"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

const checkpointUsage = "usage: shapebox audit verify-checkpoints --database-url-file FILE --installation-id HEX --public-key HEX --checkpoints FILE --sha256 HEX [--timeout D] [--retention-boundary | --proposed-cut SEQ [--previous-boundary SEQ] [--rows-pin] [--require-exact-age-cut] [--retained-rows-pin]] (retained-rows-pin requires both rows-pin and require-exact-age-cut)"

type checkpointRetention struct {
	audit.RetentionReview
	ExactBoundary bool `json:"exact_boundary"`
}

// Both commands apply this condition only after a complete signed replay.
// A match says nothing about holds or permission to remove any event.
var errAuditAgeCut = errors.New("proposed audit cut conflicts with event ages or the snapshot contains future events. Omit --require-exact-age-cut to review counts")

func requireExactAgeCutFlag(flags *flag.FlagSet, usage string) *bool {
	var enabled bool
	flags.BoolFunc("require-exact-age-cut", "require the proposed cut to match the 400-day event cutoff", func(value string) error {
		if enabled || value != "true" {
			return errors.New(usage)
		}
		enabled = true
		return nil
	})
	return &enabled
}

func exactAuditAgeCut(cut *audit.ExpiryReview) bool {
	return cut != nil && cut.WouldRemoveYounger == 0 && cut.WouldKeepExpired == 0 && cut.Future == 0
}

type checkpointReport struct {
	ExactAgeCut     bool                 `json:"exact_age_cut,omitempty"`
	RetainedRowsPin *audit.RowsPin       `json:"retained_rows_pin,omitempty"`
	RowsPin         *audit.RowsPin       `json:"rows_pin,omitempty"`
	ProposedCut     *audit.ExpiryReview  `json:"proposed_cut,omitempty"`
	Retention       *checkpointRetention `json:"retention,omitempty"`
	Result          string               `json:"result"`
	Installation    string               `json:"installation_id"`
	InitialKeyID    string               `json:"initial_key_id"`
	Digest          string               `json:"checkpoints_sha256"`
	MACChecked      bool                 `json:"mac_checked"`
	LastSignedSeq   *int64               `json:"last_signed_seq,omitempty"`
	UnsignedEvents  *int64               `json:"unsigned_events,omitempty"`
	Failure         *audit.Failure       `json:"failure,omitempty"`
}

func auditVerifyCheckpoints(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("audit verify-checkpoints", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	// A second value must never silently override a trust input.
	var database, path, installation, key, digest string
	for name, target := range map[string]*string{"database-url-file": &database, "checkpoints": &path, "installation-id": &installation, "public-key": &key, "sha256": &digest} {
		flags.Func(name, "", func(value string) error {
			if value == "" || *target != "" {
				return errors.New(checkpointUsage)
			}
			*target = value
			return nil
		})
	}
	boundary := flags.Bool("retention-boundary", false, "compare the expired prefix in the same snapshot")
	exactAge := requireExactAgeCutFlag(flags, checkpointUsage)
	var pinRows bool
	flags.BoolFunc("rows-pin", "compute the expected offline row digest", func(value string) error {
		if pinRows || value != "true" {
			return errors.New(checkpointUsage)
		}
		pinRows = true
		return nil
	})
	var pinRetained bool
	flags.BoolFunc("retained-rows-pin", "also hash the proposed retained suffix", func(value string) error {
		if pinRetained || value != "true" {
			return errors.New(checkpointUsage)
		}
		pinRetained = true
		return nil
	})
	var cut *int64
	flags.Func("proposed-cut", "review a hypothetical cut through a signed sequence", func(value string) error {
		seq, err := strconv.ParseInt(value, 10, 64)
		if err != nil || seq < 0 || strconv.FormatInt(seq, 10) != value || cut != nil {
			return errors.New(checkpointUsage)
		}
		cut = &seq
		return nil
	})
	// A retained suffix begins after a positive signed predecessor. Its
	// successor must be representable even when the suffix is empty.
	var previous int64
	flags.Func("previous-boundary", "independently retained last removed sequence", func(value string) error {
		seq, err := strconv.ParseInt(value, 10, 64)
		if err != nil || seq <= 0 || seq == math.MaxInt64 || strconv.FormatInt(seq, 10) != value || previous != 0 {
			return errors.New(checkpointUsage)
		}
		previous = seq
		return nil
	})
	timeout := flags.Duration("timeout", 10*time.Minute, "database verification timeout")
	if flags.Parse(args) != nil || flags.NArg() != 0 || (*boundary && cut != nil) || ((pinRows || *exactAge) && cut == nil) || *timeout <= 0 || database == "" || path == "" {
		return errors.New(checkpointUsage)
	}
	if pinRetained && (!pinRows || !*exactAge || cut == nil || *cut == math.MaxInt64) {
		return errors.New(checkpointUsage)
	}
	if previous != 0 && (cut == nil || previous > *cut) {
		return errors.New(checkpointUsage)
	}
	var id, first, pin [32]byte
	for _, v := range []struct {
		s    string
		dest *[32]byte
	}{{installation, &id}, {key, &first}, {digest, &pin}} {
		if len(v.s) != 64 {
			return errors.New(checkpointUsage)
		}
		if _, err := hex.Decode(v.dest[:], []byte(v.s)); err != nil || *v.dest == [32]byte{} || hex.EncodeToString(v.dest[:]) != v.s {
			return errors.New(checkpointUsage)
		}
	}
	raw, err := readOwnedFile(path, audit.MaxCheckpointBytes, errors.New("checkpoint file unreadable or invalid"))
	if err != nil {
		return err
	}
	if sha256.Sum256(raw) != pin {
		return errors.New("checkpoint file does not match retained digest")
	}
	records, err := audit.ParseCheckpoints(raw, id)
	if err != nil {
		return errors.New("invalid checkpoints for this installation")
	}
	db, err := auditDB(database)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var review audit.CheckpointReview
	var retention *checkpointRetention
	var proposed *audit.ExpiryReview
	var rowsPin, retainedPin *audit.RowsPin
	if cut != nil {
		var expiry audit.ExpiryReview
		if pinRetained {
			var rows, suffix audit.RowsPin
			expiry, rows, suffix, err = audit.ReviewDatabaseExpiryWithRetainedPin(ctx, db, id, first, records, previous, *cut)
			rowsPin, retainedPin = &rows, &suffix
		} else if pinRows {
			var rows audit.RowsPin
			expiry, rows, err = audit.ReviewDatabaseExpiryWithRowsPin(ctx, db, id, first, records, previous, *cut)
			rowsPin = &rows
		} else if previous == 0 {
			expiry, err = audit.ReviewDatabaseExpiryBoundary(ctx, db, id, first, records, *cut)
		} else {
			expiry, err = audit.ReviewDatabaseRetainedExpiryBoundary(ctx, db, id, first, records, previous, *cut)
		}
		// Cut reviews require a fully signed head. Only the events after
		// the previous boundary count towards the retention report.
		review.LastSignedSeq = expiry.PreviousBoundary + expiry.Events
		proposed = &expiry
	} else if *boundary {
		var combined audit.RetentionCheckpointReview
		combined, err = audit.ReviewRetentionWithCheckpoints(ctx, db, id, first, records)
		review = combined.CheckpointReview
		retention = &checkpointRetention{RetentionReview: combined.RetentionReview, ExactBoundary: combined.ExactBoundary}
	} else {
		review, err = audit.VerifyCheckpoints(ctx, db, id, first, records)
	}
	fingerprint := sha256.Sum256(first[:])
	report := checkpointReport{Result: audit.ResultPass, Installation: installation, InitialKeyID: hex.EncodeToString(fingerprint[:]), Digest: digest}
	var rejected *audit.CheckpointError
	switch {
	case errors.As(err, &rejected):
		report.Result = audit.ResultFail
		report.Failure = &rejected.Failure
	case errors.Is(err, audit.ErrWriterRole):
		return errors.New("checkpoint verification requires a read-only audit role")
	case err != nil:
		return errors.New("checkpoint verification could not read the chain")
	default:
		if *exactAge && !exactAuditAgeCut(proposed) {
			return errAuditAgeCut
		}
		report.ExactAgeCut = *exactAge
		report.RowsPin = rowsPin
		report.RetainedRowsPin = retainedPin
		report.ProposedCut = proposed
		report.Retention = retention
		report.LastSignedSeq, report.UnsignedEvents = &review.LastSignedSeq, &review.UnsignedEvents
		if review.UnsignedEvents > 0 {
			report.Result = audit.ResultPassUnanchoredTail
		}
	}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return err
	}
	if report.Failure != nil {
		return errAuditVerifyFailed
	}
	return nil
}

// Both retained and restored reviews require nonempty paths and canonical
// nonzero hex pins. A repeated flag must never replace a trust input.
func auditEvidenceFlags(flags *flag.FlagSet, usage error, paths map[string]*string, pins map[string]*[32]byte) {
	for name, dest := range paths {
		flags.Func(name, "", func(value string) error {
			if value == "" || *dest != "" {
				return usage
			}
			*dest = value
			return nil
		})
	}
	for name, dest := range pins {
		flags.Func(name, "", func(value string) error {
			if *dest != [32]byte{} || len(value) != 64 {
				return usage
			}
			if _, err := hex.Decode(dest[:], []byte(value)); err != nil || *dest == [32]byte{} || hex.EncodeToString(dest[:]) != value {
				return usage
			}
			return nil
		})
	}
}
