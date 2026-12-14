package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"
	"unicode/utf16"
)

// Row is one audit_events row in the form the chain hashes. Details holds
// the RFC 8785 (JCS) canonical JSON of the details object.
type Row struct {
	Seq                 int64
	EventID             string
	Schema              int16
	OccurredAt          time.Time
	ActorKind           string
	ActorID             string
	AuthnMethod         string
	AuthSessionID       string
	NodeCertFingerprint []byte
	PlatformAdmin       bool
	Action              string
	Outcome             string
	ReasonCode          string
	ProjectID           string
	TargetKind          string
	TargetID            string
	OperationID         string
	RequestID           string
	Details             []byte
	PrevHash            []byte
	RowHash             []byte
}

// Canonical is the hashed byte form of a row (design §2.4): every field in a
// fixed order, each prefixed by its length as a big-endian uint32. Integers
// are fixed-width big-endian, occurred_at is microseconds since the Unix
// epoch in UTC, and details is JCS canonical JSON. prev_hash and row_hash are
// not part of it.
func Canonical(r Row) []byte {
	var b bytes.Buffer
	field := func(p []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		b.Write(n[:])
		b.Write(p)
	}
	u64 := func(v int64) {
		var p [8]byte
		binary.BigEndian.PutUint64(p[:], uint64(v))
		field(p[:])
	}
	u64(r.Seq)
	field([]byte(r.EventID))
	field([]byte{byte(uint16(r.Schema) >> 8), byte(r.Schema)})
	u64(r.OccurredAt.UnixMicro())
	field([]byte(r.ActorKind))
	field([]byte(r.ActorID))
	field([]byte(r.AuthnMethod))
	field([]byte(r.AuthSessionID))
	field(r.NodeCertFingerprint)
	if r.PlatformAdmin {
		field([]byte{1})
	} else {
		field([]byte{0})
	}
	field([]byte(r.Action))
	field([]byte(r.Outcome))
	field([]byte(r.ReasonCode))
	field([]byte(r.ProjectID))
	field([]byte(r.TargetKind))
	field([]byte(r.TargetID))
	field([]byte(r.OperationID))
	field([]byte(r.RequestID))
	field(r.Details)
	return b.Bytes()
}

// Hash is row_hash(n) = SHA-256(Domain || Canonical(row n) || prev_hash(n)).
func Hash(r Row, prev []byte) []byte {
	h := sha256.New()
	h.Write([]byte(Domain))
	h.Write(Canonical(r))
	h.Write(prev)
	return h.Sum(nil)
}

// CanonicalJSON returns the RFC 8785 (JCS) form of a JSON document. Numbers
// must be integers within ±2^53; schema 1 writes no other number.
func CanonicalJSON(raw []byte) ([]byte, error) {
	// Reject duplicate names and malformed Unicode before encoding/json
	// can merge object members or replace invalid strings with U+FFFD.
	if !jsontext.Value(raw).IsValid() {
		return nil, errors.New("audit: invalid JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	// Only EOF after optional JSON whitespace ends the document. A syntax
	// error here must not authenticate just the valid prefix.
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("audit: trailing JSON")
	}
	var b bytes.Buffer
	if err := writeJCS(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func canonicalDetails(d map[string]any) ([]byte, error) {
	v := make(map[string]any, len(d))
	for k, x := range d {
		switch n := x.(type) {
		case int:
			v[k] = json.Number(strconv.FormatInt(int64(n), 10))
		case int64:
			v[k] = json.Number(strconv.FormatInt(n, 10))
		default:
			v[k] = x
		}
	}
	var b bytes.Buffer
	if err := writeJCS(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func writeJCS(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 64)
		if err != nil || n > maxSafeInt || n < -maxSafeInt {
			return fmt.Errorf("audit: non-integer or unsafe number %q", string(x))
		}
		b.WriteString(strconv.FormatInt(n, 10))
	case string:
		writeJCSString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeJCS(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		// RFC 8785 §3.2.3: sort by UTF-16 code units.
		slices.SortFunc(keys, func(a, c string) int { return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(c))) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCSString(b, k)
			b.WriteByte(':')
			if err := writeJCS(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("audit: unsupported JSON value %T", v)
	}
	return nil
}

// writeJCSString is the ECMAScript JSON.stringify string form RFC 8785
// requires: only the quote, the backslash and control characters are
// escaped, with the short forms where they exist.
func writeJCSString(b *bytes.Buffer, s string) {
	const hex = "0123456789abcdef"
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hex[r>>4])
				b.WriteByte(hex[r&0xf])
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}
