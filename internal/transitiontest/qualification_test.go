package transitiontest

import (
	"strings"
	"testing"
)

// TestQualificationBuildersValid runs every qualification builder: each
// panics unless its value passes the CP's validity check (SEC-63). The
// provenance names the receipt's challenge and the lane generation, so a
// node holding that acceptance reports QualificationGeneration; the root's
// receipt names another generation.
func TestQualificationBuildersValid(t *testing.T) {
	challenge := strings.Repeat("a", 32)
	p := QualificationProvenance(challenge)
	if p.Receipt.OperationID != challenge || p.Receipt.GenerationSHA256 != QualificationGeneration() || p.Lane.SHA256() != QualificationGeneration() {
		t.Fatal("provenance does not name the challenge and the lane generation")
	}
	if p.ReceiptSHA256 != QualificationProvenance(challenge).ReceiptSHA256 || p.ReceiptSHA256 == QualificationProvenance(strings.Repeat("b", 32)).ReceiptSHA256 {
		t.Fatal("provenance receipt digest is not a function of the challenge")
	}
	root := QualificationReceipt(QualificationRoot(), challenge)
	if root.GenerationSHA256 == QualificationGeneration() {
		t.Fatal("root receipt names the lane generation")
	}
	for _, o := range []string{GenerationObservation(QualificationRoot()).SHA256, GenerationObservation(QualificationLane()).SHA256} {
		if o != QualificationRoot().SHA256() && o != QualificationGeneration() {
			t.Fatal("observation digest", o)
		}
	}
}
