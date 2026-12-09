// Package authpolicy evaluates the optional authentication-strength policy
// (INS-02): accepted OIDC acr values, required amr values, a stricter
// platform-administrator requirement, local password session refusal and
// max_auth_age step-up. A nil *Policy means no policy and accepts everything,
// so an installation without authentication_policy behaves exactly as before.
//
// Refusals are typed Reason codes. Callers log the code, never token contents
// or claim values.
package authpolicy

import (
	"time"

	"github.com/shapehost/shapebox/internal/config"
)

// Claims are the authentication-strength claims of a verified ID token.
// Present reports that the claim exists (and is not JSON null); Valid that it
// had the type OIDC Core requires (acr string, amr string array, auth_time
// integer seconds). Without a policy these are recorded and ignored.
type Claims struct {
	ACR             string
	ACRPresent      bool
	ACRValid        bool
	AMR             []string
	AMRPresent      bool
	AMRValid        bool
	AuthTime        time.Time
	AuthTimePresent bool
	AuthTimeValid   bool
}

// Reason is a typed, loggable refusal code. The empty Reason means satisfied.
type Reason string

const (
	ACRMissing        Reason = "acr_missing"
	ACRMalformed      Reason = "acr_malformed"
	ACRNotAccepted    Reason = "acr_not_accepted"
	AMRMissing        Reason = "amr_missing"
	AMRMalformed      Reason = "amr_malformed"
	AMRIncomplete     Reason = "amr_incomplete"
	AuthTimeMissing   Reason = "auth_time_missing"
	AuthTimeMalformed Reason = "auth_time_malformed"
	// PlatformAdminPrefix prefixes a strength Reason that failed only the
	// stricter platform_admin requirement.
	PlatformAdminPrefix             = "platform_admin_"
	PasswordSessionRefused   Reason = "password_session_refused"
	ReauthenticationRequired Reason = "reauthentication_required"
)

type Policy struct {
	base       config.AuthenticationStrength
	admin      *config.AuthenticationStrength
	passwords  string
	maxAuthAge time.Duration
}

// New returns nil for a nil configuration. The configuration must already
// have passed config.Validate.
func New(c *config.AuthenticationPolicyConfig) *Policy {
	if c == nil {
		return nil
	}
	p := &Policy{base: c.AuthenticationStrength, passwords: c.PasswordSessions, maxAuthAge: time.Duration(c.MaxAuthAgeSeconds) * time.Second}
	if c.PlatformAdmin != nil {
		admin := *c.PlatformAdmin
		p.admin = &admin
	}
	return p
}

// MaxAuthAge is zero when step-up is not configured.
func (p *Policy) MaxAuthAge() time.Duration {
	if p == nil {
		return 0
	}
	return p.maxAuthAge
}

func check(s config.AuthenticationStrength, c Claims) Reason {
	if len(s.AcceptedACR) > 0 {
		switch {
		case !c.ACRPresent:
			return ACRMissing
		case !c.ACRValid:
			return ACRMalformed
		}
		accepted := false
		for _, v := range s.AcceptedACR {
			if v == c.ACR {
				accepted = true
			}
		}
		if !accepted {
			return ACRNotAccepted
		}
	}
	if len(s.RequiredAMR) > 0 {
		switch {
		case !c.AMRPresent:
			return AMRMissing
		case !c.AMRValid:
			return AMRMalformed
		}
		for _, want := range s.RequiredAMR {
			found := false
			for _, got := range c.AMR {
				if got == want {
					found = true
				}
			}
			if !found {
				return AMRIncomplete
			}
		}
	}
	return ""
}

// CheckOIDC applies the base requirement to every OIDC login. When step-up
// is configured the authorization request carries max_age, so OIDC Core
// requires auth_time; a token without a usable auth_time is refused.
func (p *Policy) CheckOIDC(c Claims) Reason {
	if p == nil {
		return ""
	}
	if r := check(p.base, c); r != "" {
		return r
	}
	if p.maxAuthAge > 0 {
		switch {
		case !c.AuthTimePresent:
			return AuthTimeMissing
		case !c.AuthTimeValid:
			return AuthTimeMalformed
		}
	}
	return ""
}

// CheckPlatformAdmin applies the additional platform-administrator
// requirement. It is evaluated for every OIDC login; the caller refuses only
// if the resolved local account is a platform administrator.
func (p *Policy) CheckPlatformAdmin(c Claims) Reason {
	if p == nil || p.admin == nil {
		return ""
	}
	if r := check(*p.admin, c); r != "" {
		return PlatformAdminPrefix + r
	}
	return ""
}

// RefusesAllPasswords reports password_sessions = refuse.
func (p *Policy) RefusesAllPasswords() bool {
	return p != nil && p.passwords == config.PasswordSessionsRefuse
}

// RefusesPlatformAdminPasswords reports whether a local password login of a
// platform administrator must be refused.
func (p *Policy) RefusesPlatformAdminPasswords() bool {
	return p != nil && (p.passwords == config.PasswordSessionsRefuse || p.passwords == config.PasswordSessionsRefusePlatformAdmin)
}
