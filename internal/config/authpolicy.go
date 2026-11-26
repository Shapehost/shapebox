package config

import "errors"

// AuthenticationStrength names what an OIDC ID token must assert. Values are
// provider-specific strings (INS-02): there are no defaults, and the operator
// copies them from the identity provider's documentation.
type AuthenticationStrength struct {
	// AcceptedACR lists acceptable `acr` claim values; the token's single acr
	// must equal one of them. Empty means acr is not checked.
	AcceptedACR []string `json:"accepted_acr,omitempty"`
	// RequiredAMR lists `amr` claim values that must all be present in the
	// token's amr array. Empty means amr is not checked.
	RequiredAMR []string `json:"required_amr,omitempty"`
}

// AuthenticationPolicyConfig is the optional authentication-strength policy.
// Absent (nil) keeps login, sessions and every route exactly as before.
type AuthenticationPolicyConfig struct {
	AuthenticationStrength
	// PlatformAdmin is an additional requirement for platform administrators'
	// OIDC sessions; base requirements still apply.
	PlatformAdmin *AuthenticationStrength `json:"platform_admin,omitempty"`
	// PasswordSessions decides whether local email/password login may still
	// create sessions: "allow", "refuse_platform_admin" or "refuse". It must
	// be chosen explicitly whenever any acr/amr requirement is configured,
	// because local passwords cannot satisfy them.
	PasswordSessions string `json:"password_sessions,omitempty"`
	// MaxAuthAgeSeconds, when non-zero, refuses sensitive browser actions
	// whose session authentication is older than this (step-up by re-login),
	// and asks the provider for max_age on OIDC login.
	MaxAuthAgeSeconds int64 `json:"max_auth_age_seconds,omitempty"`
}

const (
	PasswordSessionsAllow               = "allow"
	PasswordSessionsRefusePlatformAdmin = "refuse_platform_admin"
	PasswordSessionsRefuse              = "refuse"
)

// MaxAuthAgeBounds are the accepted max_auth_age_seconds values: one minute up
// to the twelve-hour session lifetime.
const (
	MinMaxAuthAgeSeconds = 60
	MaxMaxAuthAgeSeconds = 12 * 3600
)

func (s AuthenticationStrength) configured() bool {
	return len(s.AcceptedACR) > 0 || len(s.RequiredAMR) > 0
}

func validStrengthValues(values []string) bool {
	if len(values) > 16 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range values {
		if len(v) == 0 || len(v) > 256 || seen[v] {
			return false
		}
		for i := 0; i < len(v); i++ {
			if v[i] <= 0x20 || v[i] >= 0x7f {
				return false
			}
		}
		seen[v] = true
	}
	return true
}

func (s AuthenticationStrength) valid() bool {
	return validStrengthValues(s.AcceptedACR) && validStrengthValues(s.RequiredAMR)
}

// RequiresClaims reports whether any acr/amr requirement is configured.
func (p *AuthenticationPolicyConfig) RequiresClaims() bool {
	return p != nil && (p.AuthenticationStrength.configured() || p.PlatformAdmin != nil && p.PlatformAdmin.configured())
}

func (c Config) validateAuthenticationPolicy() error {
	p := c.AuthenticationPolicy
	if p == nil {
		return nil
	}
	if !p.AuthenticationStrength.valid() || p.PlatformAdmin != nil && (!p.PlatformAdmin.valid() || !p.PlatformAdmin.configured()) {
		return errors.New("authentication_policy acr/amr values must be 1-16 distinct visible ASCII strings; platform_admin must name at least one")
	}
	// acr is one value, and the base requirement also applies to platform
	// administrators: a stricter acr must therefore also be a base value, or
	// no administrator could ever sign in.
	if p.PlatformAdmin != nil && len(p.PlatformAdmin.AcceptedACR) > 0 && len(p.AcceptedACR) > 0 {
		for _, v := range p.PlatformAdmin.AcceptedACR {
			found := false
			for _, base := range p.AcceptedACR {
				found = found || base == v
			}
			if !found {
				return errors.New("authentication_policy platform_admin accepted_acr values must also be base accepted_acr values")
			}
		}
	}
	if !p.RequiresClaims() && p.PasswordSessions == "" && p.MaxAuthAgeSeconds == 0 {
		return errors.New("authentication_policy is empty")
	}
	switch p.PasswordSessions {
	case PasswordSessionsAllow, PasswordSessionsRefusePlatformAdmin, PasswordSessionsRefuse:
	case "":
		if p.RequiresClaims() {
			return errors.New("authentication_policy with acr/amr requirements must set password_sessions explicitly")
		}
	default:
		return errors.New("authentication_policy password_sessions must be allow, refuse_platform_admin or refuse")
	}
	if (p.RequiresClaims() || p.PasswordSessions == PasswordSessionsRefusePlatformAdmin || p.PasswordSessions == PasswordSessionsRefuse) && c.OIDC == nil {
		return errors.New("authentication_policy acr/amr requirements and password refusal require oidc")
	}
	if p.MaxAuthAgeSeconds != 0 && (p.MaxAuthAgeSeconds < MinMaxAuthAgeSeconds || p.MaxAuthAgeSeconds > MaxMaxAuthAgeSeconds) {
		return errors.New("authentication_policy max_auth_age_seconds must be between 60 and 43200")
	}
	return nil
}
