package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
)

// ReceiptFile is the single JSON line emitted by shapebox audit verify.
// Its digest covers the typed receipt only, not the underlying event rows.
type ReceiptFile struct {
	Receipt Receipt `json:"receipt"`
	SHA256  string  `json:"receipt_sha256"`
}

const MaxReceiptBytes = 8192

// CheckReceiptFile compares the existing CLI format with a separately
// retained digest. A matching fail receipt is still a failed chain check.
// This does not read the chain or establish who created the receipt.
func CheckReceiptFile(raw []byte, expected string) (Receipt, error) {
	var file ReceiptFile
	invalid := errors.New("audit receipt is invalid or does not match the expected digest")
	if len(raw) > MaxReceiptBytes || len(expected) != 64 || json.Unmarshal(raw, &file) != nil {
		return Receipt{}, invalid
	}
	// Require the original encoding. Decoding alone would silently accept
	// duplicate keys, additional fields and omitted zero-valued fields.
	encoded, err := json.Marshal(file)
	if err != nil || !bytes.Equal(bytes.TrimSuffix(raw, []byte("\n")), encoded) {
		return Receipt{}, invalid
	}
	r := file.Receipt
	digest, err := Digest(r)
	if err != nil || digest != file.SHA256 || digest != expected || !r.currentFormat() {
		return Receipt{}, invalid
	}
	return r, nil
}

func (r Receipt) currentFormat() bool {
	if r.MAC != "unchecked" || r.Signatures != "none" || r.Anchor != "none" ||
		r.LastAnchoredSeq != 0 || !slices.Equal(r.Limits, Limits) ||
		r.Events < 0 || r.FirstSeq < 0 || r.LastSeq < 0 || r.HeadSeq < 0 {
		return false
	}
	if r.Events == 0 {
		if r.FirstSeq != 0 || r.LastSeq != 0 {
			return false
		}
	} else if r.FirstSeq == 0 || r.LastSeq < r.FirstSeq {
		return false
	}
	switch r.Result {
	case ResultPassUnanchoredTail:
		return r.Failure == nil && (r.Events == 0 || r.LastSeq == r.HeadSeq && r.Events == r.LastSeq-r.FirstSeq+1)
	case ResultFail:
		if r.Failure == nil || r.Failure.Seq < 0 {
			return false
		}
		switch r.Failure.Kind {
		case KindHashMismatch, KindChainBreak, KindSeqGap, KindSchemaUnknown, KindRowInvalid, KindHeadMismatch:
			return true
		}
	}
	return false
}
