package audit

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func filedReceipt(t *testing.T, r Receipt) ([]byte, string) {
	t.Helper()
	digest, err := Digest(r)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the pre-existing CLI map encoding as the compatibility fixture.
	raw, err := json.Marshal(map[string]any{"receipt": r, "receipt_sha256": digest})
	if err != nil {
		t.Fatal(err)
	}
	return raw, digest
}

func TestFiledAuditReceipt(t *testing.T) {
	rows := chain(4)
	head := rows[3].RowHash
	for _, r := range []Receipt{
		verifyRows(rows, 1, 4, head), verifyRows(rows[2:], 3, 4, head),
		verifyRows(nil, 5, 4, head), verifyRows(nil, 1, 0, make([]byte, 32)),
		verifyRows(rows[:2], 1, 4, head), verifyRows(rows[1:], 1, 4, head),
	} {
		raw, pin := filedReceipt(t, r)
		for _, b := range [][]byte{raw, append(raw, '\n')} {
			got, err := CheckReceiptFile(b, pin)
			if err != nil || !reflect.DeepEqual(got, r) {
				t.Fatal("receipt mismatch", err)
			}
		}
	}
	r := verifyRows(rows, 1, 4, head)
	raw, pin := filedReceipt(t, r)
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`"events":4`), []byte(`"events":3,"events":4`), 1),
		bytes.Replace(raw, []byte(`"events":4`), []byte(`"details":"private","events":4`), 1),
		bytes.Replace(raw, []byte(`"writer_role":false,`), nil, 1),
		bytes.Replace(raw, []byte(pin), []byte(strings.Repeat("0", 64)), 1),
		append(raw, '{', '}'), raw[:len(raw)-1], append(raw, bytes.Repeat([]byte(" "), MaxReceiptBytes)...),
	} {
		if _, err := CheckReceiptFile(bad, pin); err == nil {
			t.Fatal("invalid receipt accepted")
		}
	}
	r.WriterRole = true
	replaced, _ := filedReceipt(t, r)
	if _, err := CheckReceiptFile(replaced, pin); err == nil {
		t.Fatal("replacement matched independent digest")
	}
	for _, change := range []func(*Receipt){
		func(r *Receipt) { r.Result = ResultPass }, func(r *Receipt) { r.Anchor = "signed" },
		func(r *Receipt) { r.Limits = nil }, func(r *Receipt) { r.MAC = "checked" },
		func(r *Receipt) { r.Failure = &Failure{Seq: 2, Kind: KindHashMismatch} },
		func(r *Receipt) { r.Events++ }, func(r *Receipt) { r.HeadSeq++ },
		func(r *Receipt) { r.Result = ResultFail },
		func(r *Receipt) { r.Result = ResultFail; r.Failure = &Failure{Seq: 2, Kind: "private"} },
	} {
		altered := r
		change(&altered)
		raw, digest := filedReceipt(t, altered)
		if _, err := CheckReceiptFile(raw, digest); err == nil {
			t.Fatal("unsupported receipt accepted")
		}
	}
}

func TestFiledReceiptLimitsAreIndependent(t *testing.T) {
	r := NewVerifier(1).Finish(0, make([]byte, 32))
	raw, pin := filedReceipt(t, r)
	r.Limits[0] = "changed after verification"
	if _, err := CheckReceiptFile(raw, pin); err != nil {
		t.Fatal("editing another receipt changed the expected limits", err)
	}
}
