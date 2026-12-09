package authpolicy

import (
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
)

func claims(acr string, amr ...string) Claims {
	c := Claims{}
	if acr != "" {
		c.ACR, c.ACRPresent, c.ACRValid = acr, true, true
	}
	if amr != nil {
		c.AMR, c.AMRPresent, c.AMRValid = amr, true, true
	}
	return c
}

func TestNilPolicyAcceptsEverything(t *testing.T) {
	var p *Policy
	if New(nil) != nil {
		t.Fatal("nil configuration produced a policy")
	}
	if p.CheckOIDC(Claims{}) != "" || p.CheckPlatformAdmin(Claims{}) != "" || p.MaxAuthAge() != 0 || p.RefusesAllPasswords() || p.RefusesPlatformAdminPasswords() {
		t.Fatal("nil policy refused")
	}
}

func TestCheckOIDCStrength(t *testing.T) {
	p := New(&config.AuthenticationPolicyConfig{AuthenticationStrength: config.AuthenticationStrength{AcceptedACR: []string{"urn:mfa", "urn:phr"}, RequiredAMR: []string{"mfa"}}, PasswordSessions: "allow"})
	malformedACR := claims("", "mfa")
	malformedACR.ACRPresent = true
	malformedAMR := claims("urn:mfa")
	malformedAMR.AMRPresent = true
	for _, tc := range []struct {
		name string
		c    Claims
		want Reason
	}{
		{"satisfied", claims("urn:mfa", "pwd", "mfa"), ""},
		{"second accepted acr", claims("urn:phr", "mfa"), ""},
		{"no claims", Claims{}, ACRMissing},
		{"acr not accepted", claims("urn:pwd", "mfa"), ACRNotAccepted},
		{"acr prefix is not a match", claims("urn:mf", "mfa"), ACRNotAccepted},
		{"acr malformed", malformedACR, ACRMalformed},
		{"amr missing", claims("urn:mfa"), AMRMissing},
		{"amr incomplete", claims("urn:mfa", "pwd"), AMRIncomplete},
		{"amr empty array", claims("urn:mfa", []string{}...), AMRIncomplete},
		{"amr malformed", malformedAMR, AMRMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.CheckOIDC(tc.c); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestRequiredAMRNeedsEveryValue(t *testing.T) {
	p := New(&config.AuthenticationPolicyConfig{AuthenticationStrength: config.AuthenticationStrength{RequiredAMR: []string{"pwd", "otp"}}, PasswordSessions: "allow"})
	if p.CheckOIDC(claims("", "otp", "pwd")) != "" {
		t.Fatal("all values present refused")
	}
	if p.CheckOIDC(claims("", "otp")) != AMRIncomplete || p.CheckOIDC(claims("", "pwd")) != AMRIncomplete {
		t.Fatal("one of two required amr values accepted")
	}
	// acr is not configured, so a token without acr is acceptable.
	if p.CheckOIDC(claims("", "pwd", "otp", "hwk")) != "" {
		t.Fatal("unconfigured acr checked")
	}
}

func TestPlatformAdminRequirementIsAdditional(t *testing.T) {
	p := New(&config.AuthenticationPolicyConfig{AuthenticationStrength: config.AuthenticationStrength{AcceptedACR: []string{"urn:mfa", "urn:phr"}}, PlatformAdmin: &config.AuthenticationStrength{AcceptedACR: []string{"urn:phr"}, RequiredAMR: []string{"hwk"}}, PasswordSessions: "refuse_platform_admin"})
	if p.CheckOIDC(claims("urn:mfa")) != "" {
		t.Fatal("base refused")
	}
	if got := p.CheckPlatformAdmin(claims("urn:mfa", "hwk")); got != PlatformAdminPrefix+ACRNotAccepted {
		t.Fatal(got)
	}
	if got := p.CheckPlatformAdmin(claims("urn:phr", "pwd")); got != PlatformAdminPrefix+AMRIncomplete {
		t.Fatal(got)
	}
	if got := p.CheckPlatformAdmin(claims("urn:phr")); got != PlatformAdminPrefix+AMRMissing {
		t.Fatal(got)
	}
	if p.CheckPlatformAdmin(claims("urn:phr", "hwk")) != "" {
		t.Fatal("stricter strength refused")
	}
	if !p.RefusesPlatformAdminPasswords() || p.RefusesAllPasswords() {
		t.Fatal("password mode")
	}
	if New(&config.AuthenticationPolicyConfig{AuthenticationStrength: config.AuthenticationStrength{AcceptedACR: []string{"x"}}, PasswordSessions: "allow"}).CheckPlatformAdmin(Claims{}) != "" {
		t.Fatal("absent admin block applied")
	}
}

func TestPasswordModes(t *testing.T) {
	for mode, want := range map[string][2]bool{"allow": {false, false}, "refuse_platform_admin": {false, true}, "refuse": {true, true}, "": {false, false}} {
		p := New(&config.AuthenticationPolicyConfig{PasswordSessions: mode, MaxAuthAgeSeconds: 60})
		if p.RefusesAllPasswords() != want[0] || p.RefusesPlatformAdminPasswords() != want[1] {
			t.Fatal(mode)
		}
	}
}

func TestStepUpRequiresAuthTime(t *testing.T) {
	p := New(&config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 900})
	if p.MaxAuthAge() != 15*time.Minute {
		t.Fatal(p.MaxAuthAge())
	}
	c := Claims{}
	if p.CheckOIDC(c) != AuthTimeMissing {
		t.Fatal("missing auth_time accepted")
	}
	c.AuthTimePresent = true
	if p.CheckOIDC(c) != AuthTimeMalformed {
		t.Fatal("malformed auth_time accepted")
	}
	c.AuthTimeValid, c.AuthTime = true, time.Now().Add(-time.Hour)
	// An old auth_time still signs in; sensitive actions then need step-up.
	if p.CheckOIDC(c) != "" {
		t.Fatal("valid auth_time refused")
	}
	// Without step-up, auth_time is not required.
	if New(&config.AuthenticationPolicyConfig{PasswordSessions: "allow"}).CheckOIDC(Claims{}) != "" {
		t.Fatal("auth_time required without max_auth_age")
	}
}
