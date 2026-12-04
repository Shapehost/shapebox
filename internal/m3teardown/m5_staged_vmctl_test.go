package m3teardown

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestStagedVMCTLOnlyForTheW6Resume: only the W2⁗ install's success path
// (CurrentM5, the W6 resume after the M.3 drain refusal) runs the staged
// vmctl at step 03, at the fixed path beside r4; every record keeps the
// installed vmctl, and its allowlist is unchanged.
func TestStagedVMCTLOnlyForTheW6Resume(t *testing.T) {
	prev := selected
	t.Cleanup(func() { Use(prev) })
	all := map[string]*Installation{
		"Install20261118": Install20261118, "Install20261119": Install20261119,
		"InstallM520261120": InstallM520261120, "InstallM520261122": InstallM520261122, "InstallM520261127": InstallM520261127,
		"InstallM520261130": InstallM520261130, "InstallM520261204": InstallM520261204,
		"InstallM5W3cAbandon": InstallM5W3cAbandon, "InstallM5W5Abandon": InstallM5W5Abandon, "InstallM5W3ppAbandon": InstallM5W3ppAbandon,
		"InstallM5W3ppColdAbandon": InstallM5W3ppColdAbandon, "InstallM5W3ppColdAttachAbandon": InstallM5W3ppColdAttachAbandon,
		"InstallM5W5pppAbandon": InstallM5W5pppAbandon,
	}
	if CurrentM5 != InstallM520261204 {
		t.Fatal("CurrentM5 moved: decide its staged vmctl in the same change")
	}
	for name, in := range all {
		Use(in)
		want := in == CurrentM5
		if TakesStagedVMCTL() != want {
			t.Fatalf("%s: TakesStagedVMCTL %v, want %v", name, TakesStagedVMCTL(), want)
		}
		var out bytes.Buffer
		PrintAllowlist(&out)
		step03 := ""
		for _, l := range strings.Split(out.String(), "\n") {
			if strings.HasPrefix(l, "step 03-forwarding-rollback: ") {
				step03 = l
			}
		}
		if want {
			if StagedVMCTL != "/opt/agents-cloud-lab/m5-teardown-20261204/teardown-r4/vmctl" ||
				!strings.HasPrefix(step03, "step 03-forwarding-rollback: "+StagedVMCTL+" node network-recover --config "+NetworkConfig+" (the staged vmctl") ||
				!strings.Contains(step03, "the installed "+VMCTL+" sha256 "+VMCTLSHA256+" is verified and not executed") {
				t.Fatalf("%s: staged vmctl %q, allowlist %q", name, StagedVMCTL, step03)
			}
			continue
		}
		if StagedVMCTL != "" || strings.Contains(out.String(), "teardown-r4/vmctl") || strings.Contains(step03, "staged vmctl") {
			t.Fatalf("%s: a record names a staged vmctl: %q", name, step03)
		}
		if coldForm() == nil && step03 != "step 03-forwarding-rollback: "+VMCTL+" node network-recover --config "+NetworkConfig+" (vmctl sha256 "+VMCTLSHA256+"; boot "+BootID+" only)" {
			t.Fatalf("%s: step 03 changed: %q", name, step03)
		}
	}
}

// TestCheckStagedVMCTLPin: the pin is 64 lowercase hex digits, never the
// installed release's vmctl, and refused by every binding without a staged
// vmctl (empty passes there).
func TestCheckStagedVMCTLPin(t *testing.T) {
	prev := selected
	t.Cleanup(func() { Use(prev) })
	Use(CurrentM5)
	good := strings.Repeat("0123456789abcdef", 4)
	if err := CheckStagedVMCTLPin(good); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]string{
		"":                           "plan requires the staged vmctl's SHA-256",
		good[:63]:                    "plan requires the staged vmctl's SHA-256",
		good + "0":                   "plan requires the staged vmctl's SHA-256",
		strings.ToUpper(good):        "plan requires the staged vmctl's SHA-256",
		" " + good[1:]:               "plan requires the staged vmctl's SHA-256",
		CurrentM5.VMCTLSHA256:        "is the installed release's vmctl",
		"g" + good[1:]:               "plan requires the staged vmctl's SHA-256",
		good[:32] + "\n" + good[33:]: "plan requires the staged vmctl's SHA-256",
	} {
		if err := CheckStagedVMCTLPin(v); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("pin %q: %v, want %q", v, err, want)
		}
	}
	Use(InstallM5W5pppAbandon)
	if err := CheckStagedVMCTLPin(""); err != nil {
		t.Fatal(err)
	}
	if err := CheckStagedVMCTLPin(good); err == nil || !strings.Contains(err.Error(), "a staged vmctl is an input of the W6 resume only") {
		t.Fatalf("record binding took a staged vmctl pin: %v", err)
	}
	// Plan refuses the same way, before any host access or state write.
	if _, _, err := (&Env{Root: t.TempDir()}).Plan(context.Background(), PlanOptions{BootID: BootID, Revocation: RevocationRevoked, Database: DatabaseDrop, VMCTLSHA256: good}); err == nil || !strings.Contains(err.Error(), "a staged vmctl is an input of the W6 resume only") {
		t.Fatalf("plan: %v", err)
	}
}
