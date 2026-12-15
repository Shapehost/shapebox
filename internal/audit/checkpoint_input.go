package audit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
)

// MaxCheckpointBytes bounds the complete detached checkpoint file.
// Allow 115,200 compact records for 400 days at the proposed five-minute
// cadence plus some event-triggered checkpoints. Both limits still apply.
const MaxCheckpointBytes = 80 << 20

const (
	maxCheckpointLine = 4096
	maxCheckpoints    = 131072
)

var errCheckpointInput = errors.New("audit: invalid detached checkpoint input")

// ParseCheckpoints accepts a nonempty NDJSON file in increasing sequence
// order, with LF or CRLF and an optional final newline. Each object has
// positive integer seq and created_micros, and nonzero lowercase hex
// installation_id, row_hash, key_id, mac_key_id and signature. Rotations
// add next_key_id and next_public_key together, or next_mac_key_id, or
// both. All hex fields represent 32 bytes except signature (64 bytes).
//
// Parsing checks the installation against an independent pin. Callers must
// establish completeness and freshness and run VerifyCheckpoints with an
// independently pinned first public key before trusting any record.
func ParseCheckpoints(data []byte, installation [32]byte) ([]SignedCheckpoint, error) {
	return parseCheckpoints(data, installation, MaxCheckpointBytes, maxCheckpoints)
}

func parseCheckpoints(data []byte, installation [32]byte, byteLimit, recordLimit int) ([]SignedCheckpoint, error) {
	if len(data) == 0 || len(data) > byteLimit || installation == [32]byte{} {
		return nil, errCheckpointInput
	}
	// Preallocate for compact multi-month exports without trusting a
	// declared count or allocating unbounded space for malformed input.
	count := min(bytes.Count(data, []byte{'\n'})+1, recordLimit, len(data)/400)
	records := make([]SignedCheckpoint, 0, count)
	var last int64
	for line := range bytes.Lines(data) {
		if len(records) == recordLimit {
			return nil, errCheckpointInput
		}
		if line[len(line)-1] == '\n' {
			line = bytes.TrimSuffix(line[:len(line)-1], []byte("\r"))
		}
		if len(line) > maxCheckpointLine || bytes.ContainsRune(line, '\r') {
			return nil, errCheckpointInput
		}
		var c SignedCheckpoint
		if !decodeCheckpoint(line, installation, &c) || c.Seq <= last {
			return nil, errCheckpointInput
		}
		records = append(records, c)
		last = c.Seq
	}
	return records, nil
}

func decodeCheckpoint(line []byte, installation [32]byte, c *SignedCheckpoint) bool {
	// Decode field names explicitly. Struct decoding accepts duplicate and
	// case-insensitive names, including aliases for signed fields.
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	var id [32]byte
	numbers := map[string]*int64{"seq": &c.Seq, "created_micros": &c.CreatedMicros}
	fields := map[string][]byte{
		"installation_id": id[:], "row_hash": c.RowHash[:], "key_id": c.KeyID[:],
		"mac_key_id": c.MACKeyID[:], "signature": c.Signature[:],
		"next_key_id": c.NextKeyID[:], "next_public_key": c.NextPublicKey[:],
		"next_mac_key_id": c.NextMACKeyID[:],
	}
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return false
		}
		key, ok := name.(string)
		if !ok {
			return false
		}
		value, err := d.Token()
		if err != nil {
			return false
		}
		if dst, numeric := numbers[key]; numeric {
			n, ok := value.(json.Number)
			if !ok {
				return false
			}
			i, err := n.Int64()
			if err != nil || i <= 0 || *dst != 0 {
				return false
			}
			*dst = i
			continue
		}
		dst, known := fields[key]
		s, ok := value.(string)
		if !known || !ok || len(s) != 2*len(dst) {
			return false
		}
		if _, err := hex.Decode(dst, []byte(s)); err != nil || hex.EncodeToString(dst) != s || bytes.Equal(dst, make([]byte, len(dst))) {
			return false
		}
		delete(fields, key)
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return false
	}
	_, err := d.Token()
	return err == io.EOF && id == installation && c.Seq > 0 && c.CreatedMicros > 0 &&
		fields["row_hash"] == nil && fields["key_id"] == nil && fields["mac_key_id"] == nil && fields["signature"] == nil &&
		(fields["next_key_id"] == nil) == (fields["next_public_key"] == nil)
}
