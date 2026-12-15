package serviceinstall

import "testing"

func TestUpgradeHostMissingRuntime(t *testing.T) {
	f := newUpgradeFixture(t)
	e := f.e
	// The locked probe checks the observed plan before historical review
	// authenticates it. A matching policy and helper envelope cannot supply
	// the missing fleet capacity.
	if err := checkUpgradeHost(e.Installed, e.Host, e.Generation, e.CertificateExpires, f.now); err != nil {
		t.Fatal(err)
	}
	e.Installed.Config.Runtime = nil
	if err := checkUpgradeHost(e.Installed, e.Host, e.Generation, e.CertificateExpires, f.now); err != errUpgradeHost {
		t.Fatalf("missing runtime returned %v, want %v", err, errUpgradeHost)
	}
}
