//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt

package httpapi

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
)

func TestINS01ReportAdmission(t *testing.T) {
	var s ins01ReportCheck
	leaf := &x509.Certificate{Raw: []byte("installed")}
	sum := sha256.Sum256(leaf.Raw)
	pin := machines.UpgradeReportObservation{FirstSequence: 7, Fingerprint: hex.EncodeToString(sum[:])}
	check := func(cert *x509.Certificate, seq int64, claim, accepted bool) {
		t.Helper()
		if first, ok := s.admit(cert, pin, seq); first != claim || ok != accepted {
			t.Fatalf("sequence %d first=%v accepted=%v", seq, first, ok)
		}
	}
	other := &x509.Certificate{Raw: []byte("other")}
	check(nil, 8, false, false)
	check(other, 8, false, false)
	check(leaf, 7, false, false)
	check(leaf, 8, true, true)
	check(leaf, 9, false, false)
	s.done.Store(true)
	check(leaf, 8, false, false)
	check(other, 9, false, false)
	check(leaf, 9, false, true)
}
