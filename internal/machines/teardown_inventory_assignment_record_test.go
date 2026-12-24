package machines

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// The issuer checks signatures during recovery. Use distinct opaque bytes
// here so swapping any two fields changes the expected record.
func assignmentIssuerFixture(body []byte) (teardownSignedReview, [2][]byte) {
	signature := func(b byte) []byte { return bytes.Repeat([]byte{b}, ed25519.SignatureSize) }
	return teardownSignedReview{Body: body, Signature: signature(1)}, [2][]byte{signature(2), signature(3)}
}

func refuseAssignmentIssuerRecord(t *testing.T, data []byte, pin [32]byte) {
	t.Helper()
	got, approvals, err := decodeAssignmentIssuerRecord(data, pin)
	if err == nil || got.Body != nil || got.Signature != nil || approvals[0] != nil || approvals[1] != nil {
		t.Fatal("invalid record returned issuer material")
	}
}

func TestAssignmentIssuerRecord(t *testing.T) {
	inventory, approvals := assignmentIssuerFixture([]byte("export"))
	raw, pin, err := encodeAssignmentIssuerRecord(inventory, approvals)
	if err != nil || pin != sha256.Sum256(raw) {
		t.Fatal("encode", err)
	}
	want := bytes.Join([][]byte{[]byte("shapebox/teardown-assignment-issuer/v1\x00"),
		{0, 0, 0, 6}, inventory.Body, inventory.Signature, approvals[0], approvals[1]}, nil)
	if !bytes.Equal(raw, want) {
		t.Fatal("unexpected issuer record encoding")
	}
	refuseAssignmentIssuerRecord(t, raw, [32]byte{})
	for i := range raw {
		changed := bytes.Clone(raw)
		changed[i] ^= 1
		refuseAssignmentIssuerRecord(t, changed, pin)
		if i < assignmentIssuerHeader {
			refuseAssignmentIssuerRecord(t, changed, sha256.Sum256(changed))
		}
	}
	for i := range raw {
		refuseAssignmentIssuerRecord(t, raw[:i], sha256.Sum256(raw[:i]))
	}
	extra := append(bytes.Clone(raw), 0)
	refuseAssignmentIssuerRecord(t, extra, sha256.Sum256(extra))

	got, sigs, err := decodeAssignmentIssuerRecord(raw, pin)
	if err != nil {
		t.Fatal(err)
	}
	clear(raw)
	if !bytes.Equal(got.Body, inventory.Body) || !bytes.Equal(got.Signature, inventory.Signature) ||
		!bytes.Equal(sigs[0], approvals[0]) || !bytes.Equal(sigs[1], approvals[1]) {
		t.Fatal("decoded material changed after discarding the record")
	}
}

func TestAssignmentIssuerRecordBounds(t *testing.T) {
	refuse := func(inventory teardownSignedReview, approvals [2][]byte) {
		t.Helper()
		if raw, pin, err := encodeAssignmentIssuerRecord(inventory, approvals); err == nil || raw != nil || pin != [32]byte{} {
			t.Fatal("invalid input produced an issuer record")
		}
		// Supply a matching length and fresh digest even for malformed inputs.
		raw := binary.BigEndian.AppendUint32([]byte(assignmentIssuerDomain), uint32(len(inventory.Body)))
		raw = bytes.Join([][]byte{raw, inventory.Body, inventory.Signature, approvals[0], approvals[1]}, nil)
		refuseAssignmentIssuerRecord(t, raw, sha256.Sum256(raw))
	}
	inventory, approvals := assignmentIssuerFixture([]byte{1})
	for _, bad := range [][]byte{nil, bytes.Repeat([]byte{4}, 63), make([]byte, 64), bytes.Repeat([]byte{4}, 65)} {
		refuse(teardownSignedReview{Body: inventory.Body, Signature: bad}, approvals)
		refuse(inventory, [2][]byte{bad, approvals[1]})
		refuse(inventory, [2][]byte{approvals[0], bad})
	}
	refuse(inventory, [2][]byte{inventory.Signature, approvals[1]})
	refuse(inventory, [2][]byte{approvals[0], inventory.Signature})
	refuse(inventory, [2][]byte{approvals[0], approvals[0]})
	refuse(assignmentIssuerFixture(nil))
	refuse(assignmentIssuerFixture(make([]byte, 4<<20+1)))
	for _, size := range []int{1, 4 << 20} {
		raw, pin, err := encodeAssignmentIssuerRecord(assignmentIssuerFixture(make([]byte, size)))
		if err != nil || len(raw) != assignmentIssuerFixed+size {
			t.Fatal("encode boundary", size, err)
		}
		if got, _, err := decodeAssignmentIssuerRecord(raw, pin); err != nil || len(got.Body) != size {
			t.Fatal("decode boundary", size, err)
		}
	}
}
