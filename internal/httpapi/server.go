// Package httpapi serves the initial browser authentication and project boundary.
package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/authpolicy"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/sharedlimit"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"github.com/shapehost/shapebox/internal/terminalrelay"
)

type Handler struct {
	teardownApprovals                           *teardownApprovalInbox
	upgradeHeartbeats                           *heartbeatRegistry
	upgradeAuthorizer                           *machines.UpgradeAuthorizer
	oidc                                        *oidcLogin
	policy                                      *authpolicy.Policy
	previewBroker                               *previewrelay.Broker
	customerPreview                             *machines.CustomerPreview
	previewPolicy                               *previeworigin.Policy
	previewContext                              context.Context
	previewControlSlots                         chan struct{}
	previewDataSlots                            chan struct{}
	previewManagementSlots                      *streamlimit.Pool
	fileStreamBroker                            *filestreamrelay.Broker
	fileStreamContext                           context.Context
	fileStreamSlots                             *streamlimit.Pool
	fileStreamDataSlots, fileStreamControlSlots chan struct{}
	desktopBroker                               *desktoprelay.Broker
	desktopContext                              context.Context
	desktopSlots                                *streamlimit.Pool
	desktopDataSlots                            chan struct{}
	desktopControlSlots                         chan struct{}
	publicationBackend                          machines.PublicationBackend
	publicationRetentionGrace                   time.Duration
	terminalBroker                              *terminalrelay.Broker
	terminalContext                             context.Context
	terminalSlots                               *streamlimit.Pool
	shares                                      streamlimit.Shares
	eventPool                                   *streamlimit.Pool
	eventSessions                               map[[32]byte]int
	revocations                                 *nodeRevocations
	machines                                    *machines.Store
	readiness                                   *readinessState
	service                                     *auth.Service
	enrollment                                  *enrollment.Store
	upgradeSettlements                          map[string]*machines.UpgradeSettlementReader
	origin, host, cookie                        string
	secure                                      bool
	mu                                          sync.Mutex
	login, redeem                               *throttle
	limits                                      *requestLimiter
	shared                                      *sharedlimit.Limiter
	sharedClasses                               sharedClasses
	forwarding                                  forwarding
}

func New(service *auth.Service, cfg config.Config, nodes ...*enrollment.Store) (http.Handler, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if service == nil {
		return nil, errors.New("authentication service required")
	}
	u, err := url.Parse(cfg.ExternalOrigin)
	if err != nil {
		return nil, err
	}
	oidc, err := configureOIDC(cfg)
	if err != nil {
		return nil, err
	}
	shares := cfg.StreamShares()
	proxies, err := cfg.TrustedProxies()
	if err != nil {
		return nil, err
	}
	limits := cfg.RequestLimits()
	if testRequestLimits != nil {
		limits = *testRequestLimits
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	h := &Handler{limits: newRequestLimiter(limits), forwarding: forwarding{trusted: proxies}, oidc: oidc, policy: authpolicy.New(cfg.AuthenticationPolicy), service: service, origin: cfg.ExternalOrigin, host: u.Host, secure: !cfg.DevLoopback, cookie: "__Host-shapebox", shares: shares, eventPool: streamlimit.New(operationStreamCapacity, shares), login: newLoginThrottle(), redeem: newRedeemThrottle(), shared: sharedlimit.New(service.Database()), sharedClasses: newSharedClasses(limits.Shared), readiness: &readinessState{}}
	if len(nodes) > 1 {
		return nil, errors.New("at most one enrollment store")
	}
	if len(nodes) == 1 {
		if cfg.DevLoopback {
			return nil, errors.New("enrollment requires TLS")
		}
		h.enrollment = nodes[0]
	}
	if cfg.DevLoopback {
		h.cookie = "shapebox-dev"
	}
	return h, nil
}

func NewWithMachines(service *auth.Service, cfg config.Config, nodes *enrollment.Store, store *machines.Store) (http.Handler, error) {
	var handler http.Handler
	var err error
	if nodes != nil {
		handler, err = New(service, cfg, nodes)
	} else {
		handler, err = New(service, cfg)
	}
	if err != nil {
		return nil, err
	}
	handler.(*Handler).machines = store
	handler.(*Handler).publicationBackend = machines.PublicationBackend{ID: cfg.PublicationBackendID, ConfigSHA256: cfg.PublicationBackendSHA256, Scope: cfg.PublicationBackendScope, Enabled: cfg.PublicationBackendID != ""}
	handler.(*Handler).publicationRetentionGrace = machines.DefaultPublicationRetentionGrace
	if cfg.PublicationRetentionGraceSeconds != 0 {
		handler.(*Handler).publicationRetentionGrace = time.Duration(cfg.PublicationRetentionGraceSeconds) * time.Second
	}
	return handler, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// xterm creates dynamic style elements for terminal geometry and its palette.
	// Inline scripts and style attributes remain disallowed by their own policies.
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; style-src-elem 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	if h.previewEnabled() && h.previewPolicy != nil {
		source := strings.Replace(h.previewPolicy.BaseOrigin(), "https://", "https://*.", 1)
		w.Header().Set("Content-Security-Policy", strings.Replace(w.Header().Get("Content-Security-Policy"), "form-action 'self'", "form-action 'self' "+source, 1))
	}
	if h.secure {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	if r.Host != h.host || (h.secure && r.TLS == nil) {
		failure(w, http.StatusBadRequest, "invalid_origin")
		return
	}
	// Request limits run before any route work and before any database access.
	if !limitExempt(r) {
		client, ok := h.forwarding.client(r)
		if !ok {
			untrustedForwarding(w)
			return
		}
		r = withClientKey(r, client)
		if h.limits != nil && !nodeLimited(r) && !isRedeemRoute(r.URL.Path) {
			var scope string
			var wait time.Duration
			if r, scope, wait, ok = h.limits.admitBrowser(r, h.cookie); !ok {
				rateLimited(w, scope, wait)
				return
			}
		}
	}
	if (r.URL.RawQuery != "" || r.URL.ForceQuery) && r.URL.Path != "/v1/oidc/callback" && !machineInventoryQuery(r) && !nodeInventoryQuery(r) && !publicationHolderQuery(r) && !adminInventoryQuery(r) && !snapshotRecoveryQuery(r) {
		failure(w, http.StatusBadRequest, "query_not_supported")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != h.origin {
		failure(w, http.StatusForbidden, "invalid_origin")
		return
	}
	if h.oidcRequest(w, r) {
		return
	}
	if h.fileStreamSocket(w, r) {
		return
	}
	if h.previewSocket(w, r) {
		return
	}
	if h.desktopSocket(w, r) {
		return
	}
	if h.terminalSocket(w, r) {
		return
	}
	if project, operation, ok := operationEventRoute(r.URL.Path); ok {
		h.operationEvents(w, r, project, operation)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if isMachineRoute(r.URL.Path) {
		h.machineRequest(w, r)
		return
	}
	if r.Method == http.MethodGet {
		if serveIdleAsset(w, r) || servePreviewAsset(w, r) {
			return
		}
		if serveFileStreamAsset(w, r) {
			return
		}
		if serveAccountAsset(w, r) {
			return
		}
		if serveDesktopAsset(w, r) {
			return
		}
		if serveTerminalAsset(w, r) {
			return
		}
		switch r.URL.Path {
		case "/favicon.ico":
			w.WriteHeader(http.StatusNoContent)
			return
		case "/healthz":
			writeJSON(w, 200, map[string]string{"status": "serving"})
			return
		case "/readyz":
			h.readyz(w, r)
			return
		case "/", "/login", "/setup":
			if h.previewEnabled() && h.previewPolicy != nil {
				// Cross-origin bootstrap needs the dashboard Origin, never its path or query.
				w.Header().Set("Referrer-Policy", "strict-origin")
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, page)
			return
		case "/app.js":
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			io.WriteString(w, script)
			return
		case "/app.css":
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			io.WriteString(w, styles)
			return
		}
	}
	desktopParts, desktopResource := desktopPath(r.URL.Path)
	desktopDelete := r.Method == http.MethodDelete && desktopResource && len(desktopParts) == 5 && desktopParts[4] != ""
	mutation := r.Method == http.MethodPost || desktopDelete
	if r.Method != http.MethodGet && r.Method != http.MethodPost && !desktopDelete {
		failure(w, 405, "method_not_allowed")
		return
	}
	if mutation {
		if r.Header.Get("Origin") != h.origin || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			failure(w, 403, "invalid_origin")
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			failure(w, 415, "json_required")
			return
		}
	}
	if r.Method == http.MethodPost && (r.URL.Path == "/v1/login" || r.URL.Path == "/v1/bootstrap") {
		admitted, deferred := h.login.admitLoginClient(r)
		if !admitted && !deferred {
			throttled(w)
			return
		}
		var input struct {
			Token    string `json:"token"`
			Email    string `json:"email"`
			Password string `json:"password"`
			Project  string `json:"project"`
		}
		if !decode(w, r, &input) {
			return
		}
		// Charged for every syntactically complete attempt before any account
		// lookup, so existing and unknown accounts are refused identically.
		account := emailThrottleKey(input.Email)
		if !h.login.admitLoginAccount(account, r, deferred) {
			throttled(w)
			return
		}
		// Second tier: the same address and account budgets across every
		// control-plane process and restarts (shared_limits.go).
		if !h.admitSharedCredential(w, r, sharedAddress(h.sharedClasses.loginAddress, r), h.sharedAccount(account)) {
			return
		}
		var result auth.LoginResult
		var err error
		if r.URL.Path == "/v1/bootstrap" {
			result, err = h.service.RedeemBootstrap(ctx, input.Token, input.Email, input.Password, input.Project)
		} else {
			if input.Token != "" || input.Project != "" {
				failure(w, 400, "invalid_request")
				return
			}
			// password_sessions=refuse answers every account identically,
			// before any lookup; refuse_platform_admin only after the
			// password is verified, so it discloses nothing to others.
			if h.policy.RefusesAllPasswords() {
				logPolicyRefusal("password_login", authpolicy.PasswordSessionRefused, "")
				failure(w, 403, string(authpolicy.PasswordSessionRefused))
				return
			}
			result, err = h.service.LoginWith(ctx, input.Email, input.Password, auth.PasswordLoginOptions{RefusePlatformAdmin: h.policy.RefusesPlatformAdminPasswords()})
		}
		if errors.Is(err, auth.ErrAuthenticationStrength) {
			logPolicyRefusal("password_login", authpolicy.PasswordSessionRefused, "")
			failure(w, 403, string(authpolicy.PasswordSessionRefused))
			return
		}
		if err != nil {
			authError(w, err)
			return
		}
		if r.URL.Path == "/v1/login" {
			h.login.recognize(account, r)
		}
		h.recognizeClient(r)
		h.learnSession(result.SessionToken, result.User.ID)
		http.SetCookie(w, &http.Cookie{Name: h.cookie, Value: result.SessionToken, Path: "/", Secure: h.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: result.ExpiresAt})
		writeJSON(w, 200, map[string]any{"user": result.User, "csrf": result.CSRFToken, "expires_at": result.ExpiresAt, "preview_enabled": h.previewEnabled(), "file_stream_enabled": h.fileStreamBroker != nil, "desktop_relay_enabled": h.desktopBroker != nil, "terminal_relay_enabled": h.terminalBroker != nil})
		return
	}
	cookies := r.CookiesNamed(h.cookie)
	if len(cookies) != 1 {
		failure(w, 401, "unauthorized")
		return
	}
	token := cookies[0].Value
	principal, err := h.service.Authenticate(ctx, token)
	if err != nil {
		if errors.Is(err, auth.ErrUnauthorized) {
			h.forgetSession(token)
		}
		authError(w, err)
		return
	}
	if !h.admitPrincipal(w, r, token, principal.User.ID) {
		return
	}
	if mutation {
		expected := auth.CSRF(token)
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(expected)) != 1 {
			failure(w, 403, "invalid_csrf")
			return
		}
	}
	if !h.admitStepUp(w, r, principal) {
		return
	}
	if !h.admitSharedUser(w, r, principal.User.ID) {
		return
	}
	// SEC-07: audit events of this user carry the authorizing session.
	r = r.WithContext(audit.WithRequest(r.Context(), audit.Request{UserID: principal.User.ID, AuthSessionID: principal.SessionID, AuthnMethod: audit.AuthnSession}))
	ctx = r.Context()
	if h.teardownApprovalRequest(w, r, principal) || h.upgradeHeartbeatRequest(w, r, principal) || h.upgradeAuthorizationRequest(w, r, principal) {
		return
	}
	if h.rebootRequest(w, r, principal.User.ID, principal.User.PlatformAdmin) || h.checkpointDamageRequest(w, r, principal.User.ID) || h.checkpointTransitionCheckpointRequest(w, r, principal.User.ID) || h.checkpointTransitionRecoveryRequest(w, r, principal.User.ID) || h.checkpointTransitionRequest(w, r, principal.User.ID) || h.provisioningRequest(w, r, token, principal.User.ID) || h.androidRequest(w, r, principal) || h.idleRequest(w, r, principal) || h.checkpointRequest(w, r, principal.User.ID) || h.previewRequest(w, r, principal) || h.fileStreamRequest(w, r, principal) || h.snapshotRecoveryRequest(w, r, principal.User.ID) || h.publicationRequest(w, r, principal.User.ID) || h.snapshotRequest(w, r, principal.User.ID) || h.desktopRequest(w, r, principal) || h.terminalRequest(w, r, principal) || h.guestFileRequest(w, r, principal.User.ID) || h.guestExecRequest(w, r, principal.User.ID) || h.guestExecJobRequest(w, r, principal.User.ID) || h.machineAdmissionRequest(w, r, principal.User.ID) || h.adminArtifactPolicyRequest(w, r, principal.User.ID) || h.nodeMaintenanceRequest(w, r, principal.User.ID) || h.nodeCARotationRequest(w, r, principal.User.ID) || h.publicationHolderRequest(w, r, principal.User.ID) || h.adminNodeRequest(w, r, principal.User.ID) {
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/session":
		writeJSON(w, 200, map[string]any{"user": principal.User, "csrf": auth.CSRF(token), "expires_at": principal.ExpiresAt, "preview_enabled": h.previewEnabled(), "file_stream_enabled": h.fileStreamBroker != nil, "desktop_relay_enabled": h.desktopBroker != nil, "terminal_relay_enabled": h.terminalBroker != nil})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/projects":
		projects, err := h.service.Projects(ctx, token)
		if err != nil {
			authError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"projects": projects})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/account/password":
		if !h.login.admitClient(r) || !h.login.admitAccount("user:"+principal.User.ID) {
			throttled(w)
			return
		}
		if !h.admitSharedCredential(w, r, sharedAddress(h.sharedClasses.loginAddress, r), h.sharedAccount("user:"+principal.User.ID)) {
			return
		}
		var input struct {
			Current string `json:"current_password"`
			New     string `json:"new_password"`
		}
		if !decode(w, r, &input) {
			return
		}
		if _, err = h.service.ChangePassword(ctx, token, input.Current, input.New); err != nil {
			authError(w, err)
			return
		}
		// ChangePassword revokes every session of the user, not only this one.
		h.forgetUserSessions(principal.User.ID)
		http.SetCookie(w, &http.Cookie{Name: h.cookie, Value: "", Path: "/", Secure: h.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
		w.WriteHeader(204)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/logout":
		var body struct{}
		if !decode(w, r, &body) {
			return
		}
		if err = h.service.Logout(ctx, token); err != nil {
			authError(w, err)
			return
		}
		h.forgetSession(token)
		http.SetCookie(w, &http.Cookie{Name: h.cookie, Value: "", Path: "/", Secure: h.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
		w.WriteHeader(204)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/projects/"):
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
		if len(parts) != 3 || parts[0] == "" || parts[1] != "operations" || parts[2] == "" {
			failure(w, 404, "not_found")
			return
		}
		operation, err := h.service.GetOperation(ctx, token, parts[0], parts[2])
		if err != nil {
			authError(w, err)
			return
		}
		writeJSON(w, 200, operation)
	default:
		failure(w, 404, "not_found")
	}
}

// isMachineRoute lists the node routes the dispatcher sends to machineRequest
// (the two redeem routes and every node mTLS API route). It is both the
// dispatcher condition and the request-limit classification, so the two cannot
// drift; TestRequestLimitClassificationMatchesAuthzMatrix fails when a node
// route of the authorization matrix is missing here. Node relay sockets are
// isNodeSocketRoute.
func isMachineRoute(path string) bool {
	return isNodeRebootRoute(path) || path == qualificationProvenanceAuthorizePath || isNodeCheckpointRoute(path) || isNodePublicationRoute(path) || isNodeSnapshotRoute(path) || isNodeFileRoute(path) || isNodeExecRoute(path) || isNodeExecJobRoute(path) || path == "/v1/nodes/commands/lifecycle-priority" || path == "/v1/nodes/commands/desired" || path == "/v1/nodes/commands/authorize-stop" || path == "/v1/nodes/commands/stopped" || path == "/v1/nodes/commands/authorize-delete" || path == "/v1/nodes/commands/deleted" || path == "/v1/node-enrollments/redeem" || path == "/v1/node-certificate-recoveries/redeem" || path == "/v1/nodes/commands/observe" || path == "/v1/nodes/commands/vmm-exit" || path == "/v1/nodes/commands/next" || path == "/v1/nodes/commands/ack" || path == "/v1/nodes/commands/authorize-start" || path == "/v1/nodes/heartbeat" || path == "/v1/nodes/rotate" || path == "/v1/nodes/rotate/ack" || path == "/v1/nodes/qualification/challenge" || path == "/v1/nodes/qualification/result" || path == "/v1/nodes/qualification/status" || path == "/v1/nodes/qualification/retire"
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		failure(w, 400, "invalid_request")
		return false
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		failure(w, 400, "invalid_request")
		return false
	}
	return true
}
func authError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrInvalidInput):
		failure(w, 400, "invalid_request")
	case errors.Is(err, auth.ErrUnauthorized):
		failure(w, 401, "unauthorized")
	case errors.Is(err, auth.ErrNotFound):
		failure(w, 404, "not_found")
	case errors.Is(err, auth.ErrProvisionConflict):
		failure(w, 409, "provisioning_conflict")
	case errors.Is(err, auth.ErrBootstrapUnavailable):
		failure(w, 409, "bootstrap_unavailable")
	case errors.Is(err, auth.ErrBusy):
		failure(w, 429, "try_later")
	default:
		failure(w, 503, "temporarily_unavailable")
	}
}
func failure(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}
