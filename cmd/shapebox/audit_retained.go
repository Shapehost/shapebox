package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"iter"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

const retainedUsage = "usage: shapebox audit review-retained --installation-id HEX --public-key HEX --checkpoints FILE --sha256 HEX --rows FILE --rows-sha256 HEX [--rows-bytes N] --head-seq N --head-hash HEX (--genesis | --previous-boundary N) --proposed-cut N --checked-at UTC"

var errRetainedInput = errors.New("retained audit evidence invalid or does not match independent pins")

// A bounded offline rehearsal. No database or ambient configuration inputs.
func auditReviewRetained(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("audit review-retained", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	usage := errors.New(retainedUsage)
	var checkpoints, rows string
	var id, key, checkpointPin, rowPin, headHash [32]byte
	var head, previous, cut int64
	var exactBytes int64
	flags.Func("rows-bytes", "", func(value string) error {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n <= 0 || n > 64<<30 || exactBytes != 0 || strconv.FormatInt(n, 10) != value {
			return usage
		}
		exactBytes = n
		return nil
	})
	var genesis bool
	flags.BoolFunc("genesis", "", func(value string) error {
		if genesis || value != "true" {
			return usage
		}
		genesis = true
		return nil
	})
	var checked time.Time
	for name, dest := range map[string]*string{"checkpoints": &checkpoints, "rows": &rows} {
		flags.Func(name, "", func(value string) error {
			if value == "" || *dest != "" {
				return usage
			}
			*dest = value
			return nil
		})
	}
	for name, dest := range map[string]*[32]byte{"installation-id": &id, "public-key": &key, "sha256": &checkpointPin, "rows-sha256": &rowPin, "head-hash": &headHash} {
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
	for name, dest := range map[string]*int64{"head-seq": &head, "previous-boundary": &previous, "proposed-cut": &cut} {
		seen := false // Zero is a valid explicit cut from genesis.
		flags.Func(name, "", func(value string) error {
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || seen || n < 0 || (n == 0 && name != "proposed-cut") || strconv.FormatInt(n, 10) != value {
				return usage
			}
			seen = true
			*dest = n
			return nil
		})
	}
	flags.Func("checked-at", "", func(value string) error {
		t, err := time.Parse(time.RFC3339Nano, value)
		if err != nil || !checked.IsZero() || t.Add(-400*24*time.Hour).Year() < 1 || t.UTC().Format(time.RFC3339Nano) != value {
			return usage
		}
		checked = t
		return nil
	})
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return usage
	}
	required := 11
	if exactBytes != 0 {
		required++
	}
	if flags.NFlag() != required {
		return usage
	}
	if genesis == (previous > 0) || previous > cut || cut > head {
		return usage
	}
	raw, err := readOwnedFileBounds(checkpoints, 1, audit.MaxCheckpointBytes, 0077, errRetainedInput)
	if err != nil || sha256.Sum256(raw) != checkpointPin {
		return errRetainedInput
	}
	history, err := audit.ParseCheckpoints(raw, id)
	if err != nil {
		return errRetainedInput
	}
	last := history[len(history)-1]
	if last.Seq != head || last.RowHash != headHash {
		return errRetainedInput
	}

	minimum, limit := int64(0), int64(64<<20)
	if exactBytes != 0 {
		minimum, limit = exactBytes, exactBytes
	}
	// Never emit a report until the streamed bytes, signed chain and final
	// descriptor metadata all match the independently supplied evidence.
	var review audit.ExpiryReview
	err = withOwnedFileBounds(rows, minimum, limit, 0077, errRetainedInput, func(input io.Reader) error {
		digest := sha256.New()
		events := retainedRows(io.TeeReader(input, digest))
		var scanErr error
		if genesis {
			review, scanErr = audit.ReviewExpiryBoundary(context.Background(), id, key, history, checked, cut, events)
		} else {
			review, scanErr = audit.ReviewRetainedExpiryBoundary(context.Background(), id, key, history, checked, previous, cut, events)
		}
		if scanErr != nil || !bytes.Equal(digest.Sum(nil), rowPin[:]) {
			return errRetainedInput
		}
		return nil
	})
	if err != nil {
		return errRetainedInput
	}
	keyID := sha256.Sum256(key[:])
	var unsigned int64 // The signed head must match the independent pin.
	return json.NewEncoder(out).Encode(struct {
		checkpointReport
		RowsSHA256 string `json:"rows_sha256"`
		HeadHash   string `json:"head_hash"`
	}{
		checkpointReport: checkpointReport{
			Result: audit.ResultPass, Installation: hex.EncodeToString(id[:]), InitialKeyID: hex.EncodeToString(keyID[:]),
			Digest: hex.EncodeToString(checkpointPin[:]), LastSignedSeq: &head, UnsignedEvents: &unsigned, ProposedCut: &review,
		},
		RowsSHA256: hex.EncodeToString(rowPin[:]), HeadHash: hex.EncodeToString(headHash[:]),
	})
}

// Require exactly json.Marshal(audit.Row), including zero fields. This rejects
// aliases, duplicates, unknown keys and alternate representations of bytes.
func retainedRows(input io.Reader) iter.Seq2[audit.Row, error] {
	return func(yield func(audit.Row, error) bool) {
		// ScanLines would silently strip CR from noncanonical CRLF input.
		r := bufio.NewReaderSize(input, (64<<10)+1)
		for {
			line, readErr := r.ReadSlice('\n')
			if readErr == io.EOF && len(line) == 0 {
				return
			}
			if readErr != nil && readErr != io.EOF {
				yield(audit.Row{}, errRetainedInput)
				return
			}
			line = bytes.TrimSuffix(line, []byte("\n"))
			var row audit.Row
			if len(line) > 64<<10 || json.Unmarshal(line, &row) != nil || row.OccurredAt.Location() != time.UTC {
				yield(audit.Row{}, errRetainedInput)
				return
			}
			encoded, err := json.Marshal(row)
			if err != nil || !bytes.Equal(line, encoded) {
				yield(audit.Row{}, errRetainedInput)
				return
			}
			if !yield(row, nil) || readErr == io.EOF {
				return
			}
		}
	}
}
