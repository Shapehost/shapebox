package hostruntime

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestRebootReceiptCannotBeDecodedAsExecutionAuthority(t *testing.T) {
	g, c, r := rebootFixture()
	receipt := RebootRetirementReceipt{Command: c, Graph: g, Result: r}
	if !receipt.Valid() {
		t.Fatal("invalid historical receipt")
	}
	raw, e := json.Marshal(receipt)
	if e != nil {
		t.Fatal(e)
	}
	var wire map[string]json.RawMessage
	if e = json.Unmarshal(raw, &wire); e != nil {
		t.Fatal(e)
	}
	if _, exists := wire["grant"]; exists {
		t.Fatal("historical receipt contains grant")
	}
	var execution RebootRetirementExecution
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&execution) == nil {
		t.Fatal("receipt accepted as helper execution")
	}
	receipt.Result.RetirementJournalSHA256 = c.FenceSHA256
	if receipt.Valid() {
		t.Fatal("foreign journal accepted")
	}
}
