package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func checkpointLine(c SignedCheckpoint) string {
	s := fmt.Sprintf(`{"seq":%d,"installation_id":"%x","created_micros":%d,"mac_key_id":"%x","row_hash":"%x","key_id":"%x","signature":"%x"`,
		c.Seq, checkpointBytes(1), c.CreatedMicros, c.MACKeyID, c.RowHash, c.KeyID, c.Signature)
	if c.NextKeyID != [32]byte{} {
		s += fmt.Sprintf(`,"next_key_id":"%x","next_public_key":"%x"`, c.NextKeyID, c.NextPublicKey)
	}
	if c.NextMACKeyID != [32]byte{} {
		s += fmt.Sprintf(`,"next_mac_key_id":"%x"`, c.NextMACKeyID)
	}
	return s + "}"
}

func TestParseCheckpoints(t *testing.T) {
	old, next := fixtureKey(2), fixtureKey(3)
	id, pin := checkpointBytes(1), [32]byte(old.Public().(ed25519.PublicKey))
	a := SignedCheckpoint{Seq: 5, CreatedMicros: 1797296000123456, RowHash: checkpointBytes(4), MACKeyID: checkpointBytes(5), NextPublicKey: [32]byte(next.Public().(ed25519.PublicKey))}
	a.NextKeyID = sha256.Sum256(a.NextPublicKey[:])
	signFixture(&a, old)
	b := SignedCheckpoint{Seq: 7, CreatedMicros: 1797296000123457, RowHash: checkpointBytes(6), MACKeyID: a.MACKeyID, NextMACKeyID: checkpointBytes(7)}
	signFixture(&b, next)
	c := SignedCheckpoint{Seq: 9, CreatedMicros: 1797296000123458, RowHash: checkpointBytes(8), MACKeyID: b.NextMACKeyID}
	signFixture(&c, next)
	for _, sep := range []string{"\n", "\r\n"} {
		for _, end := range []string{"", sep} {
			raw := strings.Join([]string{checkpointLine(a), checkpointLine(b), checkpointLine(c)}, sep) + end
			got, err := ParseCheckpoints([]byte(raw), id)
			if err != nil || !slices.Equal(got, []SignedCheckpoint{a, b, c}) {
				t.Fatalf("round trip: %v", err)
			}
			if err := verifySignatures(t.Context(), id, pin, got); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestParseCheckpointsRejectsAmbiguousInput(t *testing.T) {
	id := checkpointBytes(1)
	c := SignedCheckpoint{Seq: 2, CreatedMicros: 3, RowHash: checkpointBytes(0xaa), MACKeyID: checkpointBytes(4)}
	signFixture(&c, fixtureKey(2))
	s := checkpointLine(c)
	reject := func(raw string, pin [32]byte) {
		t.Helper()
		if got, err := ParseCheckpoints([]byte(raw), pin); got != nil || err != errCheckpointInput {
			t.Fatalf("expected no records and generic parse error, got %d records and %v", len(got), err)
		}
	}
	reject(s, [32]byte{})
	reject(s, checkpointBytes(2))
	for _, raw := range []string{"", " ", "[]", "null", s[:len(s)-1], s + s, s + "!", s + "\n\n", s + "\r", s + "\n" + s, s + "\n" + strings.Replace(s, `"seq":2`, `"seq":1`, 1)} {
		reject(raw, id)
	}
	for _, extra := range []string{
		`"seq":2`, `"s\u0065q":2`, `"SEQ":2`, `"created_micros":3`, `"private":"sensitive"`, `"next_mac_key_id":null`,
		`"next_key_id":"` + strings.Repeat("aa", 32) + `"`,
		`"next_public_key":"` + strings.Repeat("aa", 32) + `"`,
		`"next_mac_key_id":"` + strings.Repeat("00", 32) + `"`,
	} {
		reject("{"+extra+","+s[1:], id)
	}
	for _, field := range strings.Split(s[1:len(s)-1], ",") {
		reject("{"+field+","+s[1:], id)
		reject(strings.Replace(strings.Replace(s, field+",", "", 1), ","+field, "", 1), id)
	}
	for _, bad := range []string{"0", "-1", "2.0", "2e0", `"2"`, "null", "true", "[]", "9223372036854775808"} {
		reject(strings.Replace(s, `"seq":2`, `"seq":`+bad, 1), id)
	}
	for _, bad := range []string{"aa", strings.Repeat("00", 32), strings.Repeat("AA", 32), strings.Repeat("zz", 32)} {
		reject(strings.Replace(s, strings.Repeat("aa", 32), bad, 1), id)
	}
}

func TestParseCheckpointBounds(t *testing.T) {
	const byteLimit = 4 * maxCheckpointLine
	const recordLimit = 16
	parse := func(data []byte, id [32]byte) ([]SignedCheckpoint, error) {
		return parseCheckpoints(data, id, byteLimit, recordLimit)
	}
	id := checkpointBytes(1)
	c := SignedCheckpoint{Seq: 1, CreatedMicros: 1, RowHash: checkpointBytes(3), MACKeyID: checkpointBytes(4)}
	signFixture(&c, fixtureKey(2))
	line := checkpointLine(c)
	full := line + strings.Repeat(" ", maxCheckpointLine-len(line))
	if _, err := parse([]byte(full+"\r\n"), id); err != nil {
		t.Fatal(err)
	}
	var records bytes.Buffer
	for i := 1; i <= recordLimit+1; i++ {
		if i == recordLimit+1 {
			if got, err := parse(records.Bytes(), id); err != nil || len(got) != recordLimit {
				t.Fatal("exact record limit refused")
			}
		}
		fmt.Fprintf(&records, `{"seq":%d,%s`+"\n", i, line[len(`{"seq":1,`):])
	}
	if records.Len() > byteLimit {
		t.Fatal("record count fixture exceeds file limit")
	}
	// Include valid records up to the exact byte limit. One more LF is
	// syntactically valid but must not be accepted.
	var file bytes.Buffer
	for i := 1; i <= byteLimit/maxCheckpointLine; i++ {
		fmt.Fprintf(&file, `{"seq":%d,%s`, i, line[len(`{"seq":1,`):])
		n := i*maxCheckpointLine - file.Len()
		if i < byteLimit/maxCheckpointLine {
			file.WriteString(strings.Repeat(" ", n-1) + "\n")
		} else {
			file.WriteString(strings.Repeat(" ", n))
		}
	}
	if _, err := parse(file.Bytes(), id); err != nil {
		t.Fatal(err)
	}
	file.WriteByte('\n')
	for _, raw := range [][]byte{[]byte(full + " "), records.Bytes(), file.Bytes()} {
		if got, err := parse(raw, id); err == nil || got != nil {
			t.Fatal("expected bound failure")
		}
	}
}

func TestCheckpointCadenceBudget(t *testing.T) {
	const count = 400 * 24 * 12
	c := SignedCheckpoint{Seq: count * 10000, CreatedMicros: 1797296000123456 + count*300000000}
	if maxCheckpoints < count || MaxCheckpointBytes < count*(len(checkpointLine(c))+1) {
		t.Fatal("input budget below proposed five-minute cadence")
	}
}

// Exercise the actual production limits without making ordinary unit runs
// generate four hundred days of disposable signatures.
func TestCheckpointCadenceCapacity(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_AUDIT_CADENCE") != "1" {
		t.Skip("opt in to full checkpoint cadence test")
	}
	key := fixtureKey(2)
	id := checkpointBytes(1)
	pin := [32]byte(key.Public().(ed25519.PublicKey))
	const count = 400 * 24 * 12
	var data bytes.Buffer
	data.Grow(MaxCheckpointBytes)
	for i := 1; i <= count; i++ {
		c := SignedCheckpoint{Seq: int64(i) * 10000, CreatedMicros: 1797296000123456 + int64(i)*300000000, RowHash: sha256.Sum256([]byte(fmt.Sprint(i))), MACKeyID: checkpointBytes(4)}
		signFixture(&c, key)
		data.WriteString(checkpointLine(c))
		data.WriteByte('\n')
	}
	got, err := ParseCheckpoints(data.Bytes(), id)
	if err != nil || len(got) != count {
		t.Fatalf("parsed %d: %v", len(got), err)
	}
	if err := verifySignatures(t.Context(), id, pin, got); err != nil {
		t.Fatal(err)
	}
	t.Logf("verified %d synthetic signatures from %d bytes", len(got), data.Len())
}
