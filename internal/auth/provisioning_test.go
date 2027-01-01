package auth

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProvisionEntryMatchesOrdinaryMember(t *testing.T) {
	for _, tt := range []struct {
		entry ProvisionEntry
		role  string
		want  bool
	}{
		{ProvisionEntry{Role: "viewer"}, "viewer", true},
		{ProvisionEntry{Role: "operator"}, "operator", true},
		{ProvisionEntry{Role: "admin"}, "admin", true},
		{ProvisionEntry{Role: "viewer", Disabled: true}, "viewer", false},
		{ProvisionEntry{Role: "viewer", PlatformAdmin: true}, "viewer", false},
		{ProvisionEntry{Role: "operator"}, "viewer", false},
		{ProvisionEntry{}, "", false},
		{ProvisionEntry{Role: "unknown"}, "unknown", false},
	} {
		if got := tt.entry.MatchesOrdinaryMember(tt.role); got != tt.want {
			t.Errorf("entry %+v, role %q: got %t, want %t", tt.entry, tt.role, got, tt.want)
		}
	}
}

func TestProvisioningStrictMetadata(t *testing.T) {
	id := strings.Repeat("a", 32)
	valid := []struct {
		action string
		spec   ProvisionSpec
	}{{"user.create", ProvisionSpec{Email: "user@example.test"}}, {"project.create", ProvisionSpec{Name: "Lab", OwnerID: id}}, {"member.set", ProvisionSpec{ProjectID: id, UserID: id, Role: "viewer"}}, {"member.remove", ProvisionSpec{ProjectID: id, UserID: id}}}
	for _, v := range valid {
		if !validProvision(v.action, v.spec) {
			t.Fatal(v.action)
		}
	}
	invalid := []struct {
		action string
		spec   ProvisionSpec
	}{{"admin.create", ProvisionSpec{}}, {"user.create", ProvisionSpec{Email: "user@example.test", Role: "owner"}}, {"project.create", ProvisionSpec{Name: "Lab\n", OwnerID: id}}, {"project.create", ProvisionSpec{Name: strings.Repeat("a", 257), OwnerID: id}}, {"member.set", ProvisionSpec{ProjectID: id, UserID: id, Role: "platform_admin"}}, {"member.remove", ProvisionSpec{ProjectID: id, UserID: id, Role: "owner"}}, {"member.set", ProvisionSpec{ProjectID: "../a", UserID: id, Role: "owner"}}}
	for _, v := range invalid {
		if validProvision(v.action, v.spec) {
			t.Fatal("accepted", v.action, v.spec)
		}
	}
}

func TestProvisioningExpectedRoleValidation(t *testing.T) {
	for _, raw := range []string{`""`, `null`, `true`, `{}`} {
		var spec ProvisionSpec
		if err := json.Unmarshal([]byte(`{"expected_role":`+raw+`}`), &spec); err == nil {
			t.Fatal("accepted explicit invalid precondition", raw)
		}
	}
	id := strings.Repeat("a", 32)
	if validProvision("user.disable", ProvisionSpec{UserID: id, ExpectedRole: "viewer"}) ||
		validProvision("member.remove", ProvisionSpec{ProjectID: id, UserID: id, ExpectedRole: "unknown"}) {
		t.Fatal("accepted inappropriate role precondition")
	}
	raw, err := json.Marshal(ProvisionSpec{Role: "viewer"})
	if err != nil || string(raw) != `{"role":"viewer"}` {
		t.Fatal("legacy digest input changed", string(raw), err)
	}
}
