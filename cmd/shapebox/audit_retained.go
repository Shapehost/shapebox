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
	"math"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

const retainedUsage = "usage: shapebox audit review-retained --installation-id HEX --public-key HEX --checkpoints FILE --sha256 HEX --rows FILE --rows-sha256 HEX [--rows-bytes N] --head-seq N --head-hash HEX (--genesis | --previous-boundary N) --proposed-cut N --checked-at UTC [--require-exact-age-cut [--retained-rows-pin]]"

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
	exactAge := auditSwitch(flags, "require-exact-age-cut")
	pinRetained := auditSwitch(flags, "retained-rows-pin")
	genesis := auditSwitch(flags, "genesis")
	var checked time.Time
	auditEvidenceFlags(flags, usage,
		map[string]*string{"checkpoints": &checkpoints, "rows": &rows},
		map[string]*[32]byte{"installation-id": &id, "public-key": &key, "sha256": &checkpointPin, "rows-sha256": &rowPin, "head-hash": &headHash},
	)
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
	if *exactAge {
		required++
	}
	if *pinRetained {
		if !*exactAge || cut == math.MaxInt64 {
			return usage
		}
		required++
	}
	if exactBytes != 0 {
		required++
	}
	if flags.NFlag() != required {
		return usage
	}
	if *genesis == (previous > 0) || previous > cut || cut > head {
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
	var suffix *audit.RowsPin
	if *pinRetained {
		suffix = &audit.RowsPin{HeadHash: hex.EncodeToString(headHash[:])}
	}
	err = withOwnedFileBounds(rows, minimum, limit, 0077, errRetainedInput, func(input io.Reader) error {
		digest := sha256.New()
		events := retainedRows(io.TeeReader(input, digest), cut, suffix)
		var scanErr error
		if *genesis {
			review, scanErr = audit.ReviewExpiryBoundary(context.Background(), id, key, history, checked, cut, events)
		} else {
			review, scanErr = audit.ReviewRetainedExpiryBoundary(context.Background(), id, key, history, checked, previous, cut, events)
		}
		if scanErr != nil || !bytes.Equal(digest.Sum(nil), rowPin[:]) || (suffix != nil && suffix.Bytes > 64<<30) {
			return errRetainedInput
		}
		return nil
	})
	if err != nil {
		return errRetainedInput
	}
	if *exactAge && !exactAuditAgeCut(&review) {
		return errAuditAgeCut
	}
	keyID := sha256.Sum256(key[:])
	var unsigned int64 // The signed head must match the independent pin.
	return json.NewEncoder(out).Encode(struct {
		checkpointReport
		RowsSHA256 string `json:"rows_sha256"`
		HeadHash   string `json:"head_hash"`
	}{
		checkpointReport: checkpointReport{
			ExactAgeCut: *exactAge, RetainedRowsPin: suffix,
			Result: audit.ResultPass, Installation: hex.EncodeToString(id[:]), InitialKeyID: hex.EncodeToString(keyID[:]),
			Digest: hex.EncodeToString(checkpointPin[:]), LastSignedSeq: &head, UnsignedEvents: &unsigned, ProposedCut: &review,
		},
		RowsSHA256: hex.EncodeToString(rowPin[:]), HeadHash: hex.EncodeToString(headHash[:]),
	})
}

// Require exactly json.Marshal(audit.Row), including zero fields. This rejects
// aliases, duplicates, unknown keys and alternate representations of bytes.
func retainedRows(input io.Reader, cut int64, suffix *audit.RowsPin) iter.Seq2[audit.Row, error] {
	return func(yield func(audit.Row, error) bool) {
		// ScanLines would silently strip CR from noncanonical CRLF input.
		kept := sha256.New()
		r := bufio.NewReaderSize(input, (64<<10)+1)
		for {
			line, readErr := r.ReadSlice('\n')
			if readErr == io.EOF && len(line) == 0 {
				break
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
			if !yield(row, nil) {
				return
			}
			// The input pin covers the original bytes, including any missing
			// final newline. The independent suffix always uses one LF per row.
			if suffix != nil && row.Seq > cut {
				kept.Write(append(encoded, '\n'))
				suffix.Bytes += int64(len(encoded)) + 1
			}
			if readErr == io.EOF {
				break
			}
		}
		if suffix != nil {
			suffix.SHA256 = hex.EncodeToString(kept.Sum(nil))
		}
	}
}
