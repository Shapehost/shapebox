package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/oidclogin"
)

const oidcBrowserCookie = "__Host-agents-cloud-oidc"

type oidcProvider interface {
	AuthURL(state, nonce, verifier string) string
	VerifyIdentity(context.Context, string, string, string) (oidclogin.Identity, error)
}

type oidcLogin struct {
	config   config.OIDCConfig
	key      string
	mu       sync.Mutex
	provider oidcProvider
	load     func(context.Context) (oidcProvider, error)
}

// Discovery is lazy: an unavailable identity provider must not prevent local
// authentication or recovery. Only trusted configuration selects network targets.
func configureOIDC(c config.Config) (*oidcLogin, error) {
	if c.OIDC == nil {
		return nil, nil
	}
	secret, err := config.ReadSecret(c.OIDC.ClientSecretFile)
	if err != nil {
		return nil, errors.New("cannot read protected OIDC client secret")
	}
	settings := *c.OIDC
	sum := sha256.Sum256([]byte(settings.Issuer + "\x00" + settings.ClientID + "\x00" + c.ExternalOrigin + "/v1/oidc/callback"))
	login := &oidcLogin{config: settings, key: hex.EncodeToString(sum[:])}
	options := oidclogin.Options{}
	if c.AuthenticationPolicy != nil {
		options.MaxAgeSeconds = c.AuthenticationPolicy.MaxAuthAgeSeconds
	}
	login.load = func(ctx context.Context) (oidcProvider, error) {
		return oidclogin.NewWithOptions(ctx, settings, c.ExternalOrigin, secret, options)
	}
	return login, nil
}

func (o *oidcLogin) get(ctx context.Context) (oidcProvider, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if o.provider == nil {
		p, err := o.load(ctx)
		if err != nil {
			return nil, err
		}
		o.provider = p
	}
	return o.provider, nil
}

func (h *Handler) oidcRequest(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/oidc/") {
		return false
	}
	if r.URL.Path == "/v1/oidc/config" && r.Method == http.MethodGet && r.URL.RawQuery == "" && !r.URL.ForceQuery {
		writeJSON(w, 200, map[string]bool{"enabled": h.oidc != nil})
		return true
	}
	if h.oidc == nil {
		failure(w, 404, "not_found")
		return true
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if r.URL.Path == "/v1/oidc/start" && r.Method == http.MethodPost {
		if r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Origin") != h.origin || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			failure(w, 403, "invalid_origin")
			return true
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			failure(w, 415, "json_required")
			return true
		}
		if !h.login.admitOIDCStart(r, h.knownClient(r)) {
			throttled(w)
			return true
		}
		if !h.admitSharedCredential(w, r, sharedAddress(h.sharedClasses.loginAddress, r)) {
			return true
		}
		var input struct{}
		if !decode(w, r, &input) {
			return true
		}
		provider, err := h.oidc.get(ctx)
		if err != nil {
			failure(w, 503, "temporarily_unavailable")
			return true
		}
		values := make([]string, 4)
		for i := range values {
			values[i], err = auth.GenerateToken()
			if err != nil {
				failure(w, 503, "temporarily_unavailable")
				return true
			}
		}
		state, browser, nonce, verifier := values[0], values[1], values[2], values[3]
		if err = h.service.CreateOIDCFlow(ctx, h.oidc.key, state, browser, nonce, verifier); err != nil {
			authError(w, err)
			return true
		}
		h.login.startedOIDC(browser)
		http.SetCookie(w, &http.Cookie{Name: oidcBrowserCookie, Value: browser, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 300})
		writeJSON(w, 200, map[string]string{"authorization_url": provider.AuthURL(state, nonce, verifier)})
		return true
	}
	if r.URL.Path != "/v1/oidc/callback" || r.Method != http.MethodGet {
		failure(w, 405, "method_not_allowed")
		return true
	}
	// Do not reflect provider errors or any authorization response parameter.
	deny := func() { http.Redirect(w, r, "/login#oidc-error", http.StatusSeeOther) }
	q, err := oidcCallbackQuery(r.URL)
	if err != nil {
		deny()
		return true
	}
	cookies := r.CookiesNamed(oidcBrowserCookie)
	if len(cookies) != 1 {
		deny()
		return true
	}
	// The callback is a credential route (no anonymous global ceiling), so
	// the login throttle bounds its flow lookup like OIDC start; a flow this
	// process started may complete from the OIDC reserve.
	if !h.login.admitOIDCCallback(r, cookies[0].Value) {
		throttled(w)
		return true
	}
	if !h.admitSharedCredential(w, r, sharedAddress(h.sharedClasses.loginAddress, r)) {
		return true
	}
	nonce, verifier, err := h.service.ConsumeOIDCFlow(ctx, h.oidc.key, q.Get("state"), cookies[0].Value)
	if err != nil {
		deny()
		return true
	}
	http.SetCookie(w, &http.Cookie{Name: oidcBrowserCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	if q.Get("error") != "" || (q.Get("iss") != "" && q.Get("iss") != h.oidc.config.Issuer) {
		deny()
		return true
	}
	provider, err := h.oidc.get(ctx)
	if err != nil {
		deny()
		return true
	}
	identity, err := provider.VerifyIdentity(ctx, q.Get("code"), nonce, verifier)
	if err != nil {
		deny()
		return true
	}
	// The strength policy is evaluated only after the token is verified. A
	// refusal is logged by its typed reason, never with token or claim values.
	if reason := h.policy.CheckOIDC(identity.Claims); reason != "" {
		logPolicyRefusal("oidc_login", reason, "")
		deny()
		return true
	}
	options := auth.OIDCLoginOptions{}
	adminReason := h.policy.CheckPlatformAdmin(identity.Claims)
	options.RefusePlatformAdmin = adminReason != ""
	if h.policy.MaxAuthAge() > 0 {
		options.AuthenticatedAt = identity.Claims.AuthTime
	}
	result, err := h.service.LoginOIDCWith(ctx, h.oidc.config.Issuer, identity.Subject, options)
	if errors.Is(err, auth.ErrAuthenticationStrength) {
		logPolicyRefusal("oidc_login", adminReason, "")
	}
	if err != nil {
		deny()
		return true
	}
	h.learnSession(result.SessionToken, result.User.ID)
	h.recognizeClient(r)
	http.SetCookie(w, &http.Cookie{Name: h.cookie, Value: result.SessionToken, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: result.ExpiresAt})
	http.Redirect(w, r, "/", http.StatusSeeOther)
	return true
}

func oidcCallbackQuery(u *url.URL) (url.Values, error) {
	if len(u.RawQuery) > 8192 || u.Fragment != "" || u.RawQuery == "" {
		return nil, auth.ErrInvalidInput
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, auth.ErrInvalidInput
	}
	for k, v := range q {
		switch k {
		case "code", "state", "iss", "error", "error_description", "error_uri", "session_state":
		default:
			return nil, auth.ErrInvalidInput
		}
		if len(v) != 1 || len(v[0]) > 4096 || strings.ContainsAny(v[0], "\x00\r\n") {
			return nil, auth.ErrInvalidInput
		}
	}
	if q.Get("state") == "" || (q.Get("code") == "") == (q.Get("error") == "") {
		return nil, auth.ErrInvalidInput
	}
	return q, nil
}
