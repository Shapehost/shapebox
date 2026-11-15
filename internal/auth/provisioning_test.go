package auth

import (
	"strings"
	"testing"
)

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
