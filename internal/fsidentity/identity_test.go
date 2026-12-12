package fsidentity

import "testing"

func TestMatches(t *testing.T) {
	a := "00000000-0000-0000-0000-000000000001"
	b := "00000000-0000-0000-0000-000000000002"
	old := Stamp{a, b}
	if old.Matches(1, 2, old) || !old.Matches(1, 2, Stamp{b, b}) || old.Matches(1, 1, Stamp{b, a}) || old.Matches(1, 1, Stamp{}) || old.Matches(1, 1, Stamp{"", b}) || (Stamp{}).Matches(1, 2, old) || !(Stamp{}).Matches(1, 1, old) {
		t.Fatal("device, boot, UUID or legacy binding")
	}
}
