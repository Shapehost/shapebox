package audit

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

// Give the candidate the genuine hash of the JSON value a permissive
// decoder would see. The verifier must refuse before hash comparison.
func checkDetailsRow(t *testing.T, raw, canonical string, valid bool) {
	t.Helper()
	r := goldenRow()
	r.Seq, r.PrevHash = 1, make([]byte, sha256.Size)
	r.Details = []byte(canonical)
	r.RowHash = Hash(r, r.PrevHash)
	r.Details = []byte(raw)
	v := NewVerifier(1)
	v.Add(r)
	got := v.Finish(1, r.RowHash)
	if valid {
		if got.Result != ResultPassUnanchoredTail {
			t.Fatalf("valid details refused: %+v", got)
		}
	} else if got.Failure == nil || got.Failure.Kind != KindRowInvalid {
		t.Fatalf("malformed details accepted or hashed: %+v", got)
	}
}

func TestAuditDetailsStrictJSON(t *testing.T) {
	for name, tc := range map[string]struct {
		raw, canonical string
		valid          bool
	}{
		"duplicate":                {`{"x":0,"x":1}`, `{"x":1}`, false},
		"nested escaped duplicate": {`{"a":[{"x":0,"\u0078":1}]}`, `{"a":[{"x":1}]}`, false},
		"invalid UTF-8":            {"{\"x\":\"\xff\"}", `{"x":"�"}`, false},
		"invalid key":              {"{\"\xff\":1}", `{"�":1}`, false},
		"high surrogate":           {`{"x":"\ud83d"}`, `{"x":"�"}`, false},
		"low surrogate key":        {`{"\ude00":1}`, `{"�":1}`, false},
		"valid pair":               {`{"x":"\ud83d\ude00"}`, `{"x":"😀"}`, true},
		"replacement scalar":       {`{"x":"\ufffd"}`, `{"x":"�"}`, true},
		"distinct case":            {`{"x":1,"X":0}`, `{"X":0,"x":1}`, true},
		"literal escape":           {`{"x":"\\ud83d"}`, `{"x":"\\ud83d"}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := CanonicalJSON([]byte(tc.raw))
			if tc.valid && (err != nil || !bytes.Equal(got, []byte(tc.canonical))) || !tc.valid && (err == nil || got != nil) {
				t.Errorf("canonical details %q, error %v", got, err)
			}
			checkDetailsRow(t, tc.raw, tc.canonical, tc.valid)
		})
	}
}

func TestAuditDetailsRenderedBound(t *testing.T) {
	// Migration 0078 limits the octet length of details::text. The
	// PostgreSQL space after the colon counts even though JCS omits it.
	for _, size := range []int{2048, 2049} {
		value := strings.Repeat("x", size-len(`{"a": ""}`))
		raw := `{"a": "` + value + `"}`
		canonical := `{"a":"` + value + `"}`
		checkDetailsRow(t, raw, canonical, size == 2048)
	}
	checkDetailsRow(t, `{"x":1}`+strings.Repeat(" ", 2048), `{"x":1}`, false)
	checkDetailsRow(t, `[]`, `[]`, false)
}
