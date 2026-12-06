//go:build linux

package m5purge

import (
	"testing"
)

// TestTeardownReceiptIdleExitedField: the LAB-56 receipt field
// unrelated_running_services_idle_exited is accepted by the strict receipt
// decoding (new receipts), a receipt without it (the W6 receipt) still
// plans and applies, and any other unknown key still refuses.
func TestTeardownReceiptIdleExitedField(t *testing.T) {
	for _, md := range modes {
		t.Run(md.name, func(t *testing.T) {
			f := newFixtureMode(t, md.mode)
			f.td().ReceiptSHA256 = f.rewrite(teardownReceipt, func(rc map[string]any) {
				if _, ok := rc["unrelated_running_services_idle_exited"]; ok {
					t.Fatal("fixture receipt already carries the field")
				}
				rc["unrelated_running_services_idle_exited"] = []any{"fwupd.service"}
			})
			sha, _ := f.mustPlan()
			if _, err := f.apply(sha); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("without the field", func(t *testing.T) {
		f := newFixtureMode(t, modeSuccess)
		f.td().ReceiptSHA256 = f.rewrite(teardownReceipt, func(rc map[string]any) { delete(rc, "unrelated_running_services_idle_exited") })
		sha, _ := f.mustPlan()
		if _, err := f.apply(sha); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("another unknown key", func(t *testing.T) {
		f := newFixtureMode(t, modeSuccess)
		f.td().ReceiptSHA256 = f.rewrite(teardownReceipt, func(rc map[string]any) { rc["unrelated_running_services_idle"] = []any{"fwupd.service"} })
		if _, _, err := f.plan(); err == nil {
			t.Fatal("plan accepted an unknown receipt key")
		}
	})
}
