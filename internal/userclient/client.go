package userclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type Config struct {
	Origin, StateDirectory, CAFile string
	DevLoopback                    bool
}
type session struct {
	Version   int       `json:"version"`
	Origin    string    `json:"origin"`
	UserID    string    `json:"user_id"`
	Cookie    string    `json:"cookie"`
	CSRF      string    `json:"csrf"`
	ExpiresAt time.Time `json:"expires_at"`
}
type Client struct {
	execFile, execID string
	cfg              Config
	http             *http.Client
	store            *storage
	session          session
}
type APIError struct {
	Status int
	Code   string
	// DesktopCapacityScope identifies the pool bound reported by a refused
	// desktop attachment. Ordinary API responses and saved errors leave it empty.
	DesktopCapacityScope string `json:"-"`
	// Reason is the typed refusal reason some conflicts carry (for example a
	// checkpoint transition cancellation refusal); empty otherwise.
	Reason string
	// CheckpointHolds and CheckpointHoldDiskMiB are the node's remaining
	// checkpoint holds of a checkpoint_holds_remain node-revoke refusal
	// (CKP-104); zero otherwise.
	CheckpointHolds       int64
	CheckpointHoldDiskMiB int64
}

func (e *APIError) Error() string {
	if e.Code == "checkpoint_holds_remain" {
		return fmt.Sprintf("API request rejected: checkpoint_holds_remain (%d checkpoint holds, %d MiB)", e.CheckpointHolds, e.CheckpointHoldDiskMiB)
	}
	if e.Reason != "" {
		return "API request rejected: " + e.Code + " (reason: " + e.Reason + ")"
	}
	return "API request rejected: " + e.Code
}

var operationIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var codePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

// ValidTombstoneOperationID reports whether id can identify a reviewed deletion.
func ValidTombstoneOperationID(id string) bool {
	return operationIDPattern.MatchString(id)
}

// ValidRestoreBefore reports whether id can identify a restore history boundary.
func ValidRestoreBefore(id string) bool {
	return operationIDPattern.MatchString(id)
}

func Open(cfg Config) (*Client, error) {
	u, e := url.Parse(cfg.Origin)
	if e != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("origin must be an absolute HTTPS origin without path or credentials")
	}
	if cfg.DevLoopback {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || ip == nil || !ip.IsLoopback() || cfg.CAFile != "" {
			return nil, errors.New("development mode requires literal loopback HTTP without custom CA")
		}
	} else if u.Scheme != "https" {
		return nil, errors.New("HTTPS required; HTTP requires explicit loopback development mode")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		fd, e := unix.Open(cfg.CAFile, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return nil, errors.New("cannot read CA file")
		}
		f := os.NewFile(uintptr(fd), "CA file")
		info, e := f.Stat()
		if e != nil || !info.Mode().IsRegular() {
			f.Close()
			return nil, errors.New("CA file must be a regular file")
		}
		data, e := io.ReadAll(io.LimitReader(f, 1048577))
		f.Close()
		if e != nil || len(data) > 1048576 {
			return nil, errors.New("invalid CA file")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(data) {
			return nil, errors.New("invalid CA file")
		}
		tlsConfig.RootCAs = roots
	}
	s, e := openStorage(cfg.StateDirectory)
	if e != nil {
		return nil, e
	}
	c := &Client{cfg: cfg, store: s, http: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig, Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if e = s.read("session.json", &c.session); e != nil && !errors.Is(e, os.ErrNotExist) {
		c.Close()
		return nil, e
	}
	if c.session.Version != 0 && (c.session.Version != 1 || c.session.Origin != cfg.Origin) {
		c.Close()
		return nil, errors.New("state belongs to another origin")
	}
	return c, nil
}
func (c *Client) Close() {
	if c.store != nil {
		c.store.close()
		c.store = nil
	}
	c.http.CloseIdleConnections()
}
func (c *Client) cookieName() string {
	if c.cfg.DevLoopback {
		return "shapebox-dev"
	}
	return "__Host-shapebox"
}
func (c *Client) authenticated() error {
	if c.session.Cookie == "" || c.session.CSRF == "" || c.session.UserID == "" || !time.Now().Before(c.session.ExpiresAt) {
		return errors.New("login required")
	}
	return nil
}
func (c *Client) clearSession() error {
	c.session = session{Version: 1, Origin: c.cfg.Origin}
	return c.store.write("session.json", c.session)
}
func (c *Client) request(ctx context.Context, path, method string, body []byte, authenticated bool) (json.RawMessage, []*http.Cookie, error) {
	if authenticated {
		if e := c.authenticated(); e != nil {
			return nil, nil, e
		}
	}
	req, e := http.NewRequestWithContext(ctx, method, c.cfg.Origin+path, bytes.NewReader(body))
	if e != nil {
		return nil, nil, errors.New("invalid API request")
	}
	req.Header.Set("Accept", "application/json")
	if method != "GET" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", c.cfg.Origin)
		if authenticated {
			req.Header.Set("X-CSRF-Token", c.session.CSRF)
		}
	}
	if authenticated {
		req.AddCookie(&http.Cookie{Name: c.cookieName(), Value: c.session.Cookie})
	}
	response, e := c.http.Do(req)
	if e != nil {
		if method == "GET" {
			return nil, nil, errReadTransport
		}
		return nil, nil, errors.New("API transport failed; mutation outcome may be unknown")
	}
	defer response.Body.Close()
	if response.StatusCode == 401 && authenticated {
		if e = c.clearSession(); e != nil {
			return nil, nil, errors.New("session rejected and local invalidation failed")
		}
	}
	data, e := io.ReadAll(io.LimitReader(response.Body, maxDocument+1))
	if e != nil && method == "GET" {
		return nil, nil, errReadTransport
	}
	if e != nil || len(data) > maxDocument {
		return nil, nil, errors.New("API response incomplete or exceeds bound")
	}

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var result struct {
			Error           string `json:"error"`
			Reason          string `json:"reason"`
			AdmissionStatus string `json:"admission_status"`
			Retryable       bool   `json:"retryable"`
			CheckpointHolds int64  `json:"checkpoint_holds"`
			CheckpointMiB   int64  `json:"checkpoint_hold_disk_mib"`
		}
		decodeErr := json.Unmarshal(data, &result)
		if decodeErr == nil && response.StatusCode == 409 && retirementNonAdmission(data) {
			return nil, nil, &AdmissionPendingError{}
		}
		if !codePattern.MatchString(result.Error) {
			result.Error = "request_failed"
		}
		if !codePattern.MatchString(result.Reason) {
			result.Reason = ""
		}
		out := &APIError{Status: response.StatusCode, Code: result.Error, Reason: result.Reason}
		if out.Code == "checkpoint_holds_remain" && result.CheckpointHolds > 0 && result.CheckpointMiB >= 0 {
			out.CheckpointHolds, out.CheckpointHoldDiskMiB = result.CheckpointHolds, result.CheckpointMiB
		}
		return nil, nil, out
	}
	// Logout is synchronous. A queued or unrelated JSON response must
	// not erase the only local credential needed to finish revocation.
	if path == "/v1/logout" && response.StatusCode != http.StatusNoContent {
		return nil, nil, errors.New("logout confirmation missing")
	}
	if response.StatusCode == 204 {
		data = []byte(`{}`)
	}
	if !json.Valid(data) {
		return nil, nil, errors.New("invalid API response")
	}
	return data, response.Cookies(), nil
}

type authenticatedSession struct {
	User struct {
		ID            string `json:"id"`
		Email         string `json:"email"`
		PlatformAdmin bool   `json:"platform_admin"`
	} `json:"user"`
	CSRF      string    `json:"csrf"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (c *Client) currentSession(ctx context.Context) (*authenticatedSession, error) {
	data, _, err := c.request(ctx, "/v1/session", "GET", nil, true)
	if err != nil {
		return nil, err
	}
	var result authenticatedSession
	if !uniqueKeys(data) || json.Unmarshal(data, &result) != nil || result.User.ID != c.session.UserID || result.CSRF == "" || !time.Now().Before(result.ExpiresAt) {
		return nil, errors.New("invalid authenticated session response")
	}
	return &result, nil
}

// Session verifies the stored cookie against the server and returns no bearer material.
func (c *Client) Session(ctx context.Context) (json.RawMessage, error) {
	result, e := c.currentSession(ctx)
	if e != nil {
		return nil, e
	}
	c.session.CSRF = result.CSRF
	c.session.ExpiresAt = result.ExpiresAt
	if e = c.store.write("session.json", c.session); e != nil {
		return nil, e
	}
	return json.Marshal(struct {
		User      any       `json:"user"`
		ExpiresAt time.Time `json:"expires_at"`
	}{result.User, result.ExpiresAt})
}

// Login never returns the session cookie or CSRF token to output callers.
func (c *Client) Login(ctx context.Context, email, password string) error {
	if email == "" || len(email) > 254 || password == "" || len(password) > 1024 {
		return errors.New("email and password required within bounds")
	}
	body, _ := json.Marshal(map[string]string{"email": email, "password": password})
	data, cookies, e := c.request(ctx, "/v1/login", "POST", body, false)
	if e != nil {
		return e
	}
	var result struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		CSRF      string    `json:"csrf"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if json.Unmarshal(data, &result) != nil || result.User.ID == "" || result.CSRF == "" || !time.Now().Before(result.ExpiresAt) {
		return errors.New("invalid login response")
	}
	token := ""
	for _, cookie := range cookies {
		if cookie.Name == c.cookieName() {
			if token != "" || cookie.Domain != "" || cookie.Path != "/" || !cookie.HttpOnly || (!c.cfg.DevLoopback && !cookie.Secure) || cookie.Value == "" {
				return errors.New("invalid session cookie")
			}
			token = cookie.Value
		}
	}
	if token == "" {
		return errors.New("login did not return the expected protected cookie")
	}
	c.session = session{1, c.cfg.Origin, result.User.ID, token, result.CSRF, result.ExpiresAt}
	return c.store.write("session.json", c.session)
}
func (c *Client) Logout(ctx context.Context) error {
	_, _, e := c.request(ctx, "/v1/logout", "POST", []byte(`{}`), true)
	if e != nil {
		return e
	}
	return c.clearSession()
}
func (c *Client) Get(ctx context.Context, project, resource, id string) (json.RawMessage, error) {
	path := "/v1/projects"
	if resource != "projects" {
		if !identifier.MatchString(project) {
			return nil, errors.New("project ID required")
		}
		path += "/" + url.PathEscape(project) + "/"
		switch resource {
		case "templates":
			path += "machine-templates"
		case "machines":
			return c.MachineInventory(ctx, project, "all", "", 100, false)
		case "publications":
			path += "publications"
		case "publication":
			if !identifier.MatchString(id) {
				return nil, errors.New("publication ID required")
			}
			path += "publications/" + url.PathEscape(id)
		case "publication-retention":
			if !identifier.MatchString(id) {
				return nil, errors.New("publication ID required")
			}
			path += "publications/" + url.PathEscape(id) + "/retention"
		case "snapshot-recovery":
			path += "snapshot-recovery?restore_page=1"
			if id != "" {
				if !ValidRestoreBefore(id) {
					return nil, errors.New("invalid restore operation cursor")
				}
				path += "&restore_before=" + url.QueryEscape(id)
			}
		case "snapshots":
			path += "snapshots"
		case "checkpoint-cold-status":
			if !identifier.MatchString(id) {
				return nil, errors.New("machine ID required")
			}
			path += "machines/" + url.PathEscape(id) + "/checkpoint-cold-recover"
		case "checkpoint":
			if !identifier.MatchString(id) {
				return nil, errors.New("checkpoint ID required")
			}
			path += "checkpoints/" + url.PathEscape(id)
		case "snapshot":
			if !identifier.MatchString(id) {
				return nil, errors.New("snapshot ID required")
			}
			path += "snapshots/" + url.PathEscape(id)
		case "operation":
			if !identifier.MatchString(id) {
				return nil, errors.New("operation ID required")
			}
			path += "operations/" + url.PathEscape(id)
		default:
			return nil, errors.New("unknown read resource")
		}
	}
	data, _, e := c.request(ctx, path, "GET", nil, true)
	// Older servers reject all recovery queries. Only the first window
	// can be satisfied by their complete, unpaged response.
	if refusal, ok := e.(*APIError); ok && resource == "snapshot-recovery" && id == "" && refusal.Status == 400 && refusal.Code == "query_not_supported" {
		data, _, e = c.request(ctx, strings.TrimSuffix(path, "?restore_page=1"), "GET", nil, true)
	}
	if e == nil && (resource == "snapshot" || resource == "snapshots" || resource == "snapshot-recovery") && !validSnapshotRead(data, resource, project, id) {
		return nil, errors.New("snapshot response does not match request")
	}
	if e == nil && resource == "checkpoint-cold-status" && !validMachineAdmission(project, resource, id, data, nil) {
		return nil, errors.New("cold recovery status does not match request")
	}
	if e == nil && resource == "operation" {
		var op struct{ ID, ProjectID string }
		// Operation fields are typed, but DesiredState and ObservedState
		// are arbitrary JSON whose object keys are case-sensitive.
		if !uniqueObjectKeys(data, false) || json.Unmarshal(data, &op) != nil || op.ID != id || op.ProjectID != project {
			return nil, errors.New("operation response does not match request")
		}
	}
	return data, e
}

type pendingRequest struct {
	Version   int             `json:"version"`
	Origin    string          `json:"origin"`
	UserID    string          `json:"user_id"`
	Project   string          `json:"project"`
	Action    string          `json:"action"`
	Target    string          `json:"target"`
	Body      json.RawMessage `json:"body"`
	Response  json.RawMessage `json:"response,omitempty"`
	Rejection *APIError       `json:"rejection,omitempty"`
}

// Mutate persists exact request bytes before transmission. Reusing a request name
// with different scope/inputs fails, including after a completed response.
func (c *Client) Mutate(ctx context.Context, name, project, action, target string) (json.RawMessage, error) {
	return c.mutate(ctx, name, project, action, target, false)
}
func (c *Client) ColdRecoverCheckpoint(ctx context.Context, name, project, machine string, acknowledge bool) (json.RawMessage, error) {
	if !acknowledge {
		return nil, errors.New("cold recovery requires explicit acknowledgment of RAM and process loss")
	}
	return c.mutate(ctx, name, project, "checkpoint-cold-recover", machine, true)
}
func (c *Client) RecoverUncertainColdCheckpoint(ctx context.Context, name, project, machine string, acknowledge bool) (json.RawMessage, error) {
	if !acknowledge {
		return nil, errors.New("uncertain cold recovery requires explicit target data loss acknowledgment")
	}
	return c.mutate(ctx, name, project, "checkpoint-cold-recover-uncertain", machine, true)
}
func (c *Client) RecoverContainedColdCheckpoint(ctx context.Context, name, project, machine string, terminate, discard bool) (json.RawMessage, error) {
	if !terminate || !discard {
		return nil, errors.New("contained recovery requires explicit termination and target data loss acknowledgments")
	}
	return c.mutate(ctx, name, project, "checkpoint-cold-recover-contained", machine, true)
}

// RevokePublicationDeletion binds a revocation to one deletion operation.
// The request name retains that binding across retries.
func (c *Client) RevokePublicationDeletion(ctx context.Context, name, project, publication, operation string) (json.RawMessage, error) {
	return c.mutateWith(ctx, name, project, "publication-delete-revoke", publication, false, map[string]string{"tombstone_operation_id": operation})
}

// ReassignPublicationCollection asks a platform administrator's control plane to
// move a deletion tombstone's remote collection to another node after the
// current collector was revoked or declared lost.
func (c *Client) ReassignPublicationCollection(ctx context.Context, name, project, publication, toNode, disposition string) (json.RawMessage, error) {
	if !identifier.MatchString(toNode) || (disposition != "source_revoked" && disposition != "source_declared_lost") {
		return nil, errors.New("target node and source disposition source_revoked or source_declared_lost required")
	}
	return c.mutateWith(ctx, name, project, "publication-collection-reassign", publication, false, map[string]string{"to_node_id": toNode, "disposition": disposition})
}
func (c *Client) mutate(ctx context.Context, name, project, action, target string, acknowledge bool) (json.RawMessage, error) {
	return c.mutateWith(ctx, name, project, action, target, acknowledge, nil)
}
func (c *Client) mutateWith(ctx context.Context, name, project, action, target string, acknowledge bool, extra map[string]string) (json.RawMessage, error) {
	return c.namedMutation(ctx, name, project, action, target, acknowledge, extra, mutationReusable)
}

// ReplayPublicationRestore reuses an existing named restore admission. If
// its private request file is missing it cannot safely generate a new key.
func (c *Client) ReplayPublicationRestore(ctx context.Context, name, project, publication string) (json.RawMessage, error) {
	return c.namedMutation(ctx, name, project, "publication-restore", publication, false, nil, mutationReplayOnly)
}

type mutationMode uint8

const (
	mutationReusable mutationMode = iota
	mutationReplayOnly
	mutationFreshLaunch
)

// FreshLaunch requires a new durable request and a launch admission that ran
// the scheduler's eligibility checks. A retained response can still contain
// replayed=false. Leave the record for ordinary Mutate reconciliation.
func (c *Client) FreshLaunch(ctx context.Context, name, project, action, target string) (json.RawMessage, error) {
	switch action {
	case "create", "start", "snapshot-restore", "resume":
		return c.namedMutation(ctx, name, project, action, target, false, nil, mutationFreshLaunch)
	default:
		return nil, errors.New("unsupported launch action")
	}
}

func (c *Client) namedMutation(ctx context.Context, name, project, action, target string, acknowledge bool, extra map[string]string, mode mutationMode) (json.RawMessage, error) {
	if e := c.authenticated(); e != nil {
		return nil, e
	}
	if !identifier.MatchString(name) || !identifier.MatchString(project) || !identifier.MatchString(target) {
		return nil, errors.New("request name, project and target identifiers required")
	}
	switch {
	case action == "publication-collection-reassign":
		if len(extra) != 2 || extra["to_node_id"] == "" || extra["disposition"] == "" {
			return nil, errors.New("unsupported mutation")
		}
	case action == "publication-delete-revoke" && len(extra) != 0:
		if len(extra) != 1 || !ValidTombstoneOperationID(extra["tombstone_operation_id"]) {
			return nil, errors.New("tombstone operation ID must be 32 lowercase hex digits")
		}
	case len(extra) != 0:
		return nil, errors.New("unsupported mutation")
	}
	if !((action == "checkpoint-cold-recover" || action == "checkpoint-cold-recover-uncertain" || action == "checkpoint-cold-recover-contained") && acknowledge) && action != "checkpoint-cold-dispose" && action != "checkpoint-collect" && action != "checkpoint-cancel" && action != "checkpoint-abort" && action != "checkpoint-suspend-abort" && action != "checkpoint-delete" && action != "suspend" && action != "resume" && action != "create" && action != "start" && action != "stop" && action != "delete" && action != "snapshot-create" && action != "snapshot-delete" && action != "snapshot-restore" && action != "snapshot-publish" && action != "publication-cancel" && action != "publication-restore" && action != "publication-restore-abort" && action != "publication-delete" && action != "publication-delete-revoke" && action != "publication-collection-reassign" {
		return nil, errors.New("unsupported mutation")
	}
	file := "request-" + name + ".json"
	// The directory lock excludes other clients, but two calls on this
	// client must not both create a key for the same missing request.
	if _, busy := c.store.mutations.LoadOrStore(file, struct{}{}); busy {
		return nil, errors.New("named mutation already in progress")
	}
	defer c.store.mutations.Delete(file)
	var p pendingRequest
	e := c.store.read(file, &p)
	if errors.Is(e, os.ErrNotExist) {
		if mode == mutationReplayOnly {
			return nil, errors.New("missing retained restore request")
		}
		if e = c.store.requestBudget(); e != nil {
			return nil, e
		}
		var key [32]byte
		if _, e = rand.Read(key[:]); e != nil {
			return nil, e
		}
		body := map[string]any{"key": hex.EncodeToString(key[:])}
		if action == "checkpoint-cold-recover" {
			body["acknowledge_process_loss"] = true
		}
		if action == "checkpoint-cold-recover-uncertain" {
			body["acknowledge_target_data_loss"] = true
		}
		if action == "checkpoint-cold-recover-contained" {
			body["acknowledge_target_data_loss"] = true
			body["acknowledge_termination"] = true
		}
		if action == "create" {
			body["template_id"] = target
		}
		for k, v := range extra {
			body[k] = v
		}
		encoded, _ := json.Marshal(body)
		p = pendingRequest{Version: 1, Origin: c.cfg.Origin, UserID: c.session.UserID, Project: project, Action: action, Target: target, Body: encoded}
		if e = c.store.write(file, p); e != nil {
			return nil, e
		}
	} else if e != nil {
		return nil, e
	} else if mode == mutationFreshLaunch {
		return nil, errors.New("launch request already exists; reconcile the retained request")
	}
	if p.Version != 1 || p.Origin != c.cfg.Origin || p.UserID != c.session.UserID || p.Project != project || p.Action != action || p.Target != target {
		return nil, errors.New("request name is already bound to different inputs or identity")
	}
	var body map[string]any
	if json.Unmarshal(p.Body, &body) != nil {
		return nil, errors.New("invalid retained request")
	}
	key, ok := body["key"].(string)
	validBody := action == "checkpoint-cold-recover-contained" && acknowledge && len(body) == 3 && body["acknowledge_target_data_loss"] == true && body["acknowledge_termination"] == true || action == "create" && len(body) == 2 && body["template_id"] == target || action == "checkpoint-cold-recover" && acknowledge && len(body) == 2 && body["acknowledge_process_loss"] == true || action == "checkpoint-cold-recover-uncertain" && acknowledge && len(body) == 2 && body["acknowledge_target_data_loss"] == true || action == "publication-collection-reassign" && len(body) == 3 && body["to_node_id"] == extra["to_node_id"] && body["disposition"] == extra["disposition"] || action != "create" && action != "checkpoint-cold-recover" && action != "checkpoint-cold-recover-uncertain" && action != "checkpoint-cold-recover-contained" && action != "publication-collection-reassign" && len(body) == 1
	if action == "publication-delete-revoke" && len(extra) != 0 {
		validBody = len(body) == 2 && body["tombstone_operation_id"] == extra["tombstone_operation_id"]
	}
	if !ok || len(key) != 64 || !validBody {
		return nil, errors.New("invalid retained request")
	}
	if _, e = hex.DecodeString(key); e != nil {
		return nil, errors.New("invalid retained request key")
	}
	if p.Rejection != nil {
		if !codePattern.MatchString(p.Rejection.Code) || p.Rejection.Status < 400 || p.Rejection.Status >= 500 {
			return nil, errors.New("invalid retained rejection")
		}
		return nil, p.Rejection
	}
	if len(p.Response) > 0 {
		catalog, e := c.Get(ctx, project, "templates", "")
		if e != nil {
			return nil, e
		}
		var access struct {
			CanManage bool `json:"can_manage"`
		}
		if json.Unmarshal(catalog, &access) != nil || !access.CanManage {
			return nil, &APIError{Status: 403, Code: "unauthorized"}
		}
		// Collector reassignment also requires current platform authority.
		// Project management alone permits the other publication actions.
		if action == "publication-collection-reassign" {
			session, err := c.currentSession(ctx)
			if err != nil {
				return nil, err
			}
			if !session.User.PlatformAdmin {
				return nil, &APIError{Status: 403, Code: "unauthorized"}
			}
		}
		if !validMachineAdmission(project, action, target, p.Response, extra) {
			return nil, errors.New("invalid retained machine admission")
		}
		return p.Response, nil
	}
	path := "/v1/projects/" + project + "/machines"
	if action == "checkpoint-collect" {
		path = "/v1/projects/" + project + "/checkpoints/" + target + "/collect"
	} else if action == "checkpoint-cancel" {
		path = "/v1/projects/" + project + "/checkpoints/" + target + "/cancel"
	} else if action == "snapshot-publish" {
		path = "/v1/projects/" + url.PathEscape(project) + "/snapshots/" + url.PathEscape(target) + "/publications"
	} else if action == "publication-cancel" || action == "publication-restore" || action == "publication-delete" || action == "publication-delete-revoke" || action == "publication-collection-reassign" {
		path = "/v1/projects/" + url.PathEscape(project) + "/publications/" + url.PathEscape(target) + "/" + strings.TrimPrefix(action, "publication-")
	} else if action == "snapshot-create" {
		path += "/" + target + "/snapshots"
	} else if action == "snapshot-delete" || action == "snapshot-restore" {
		path = "/v1/projects/" + project + "/snapshots/" + target + "/" + strings.TrimPrefix(action, "snapshot-")
	} else if action != "create" {
		path += "/" + target + "/" + action
	}
	data, _, e := c.request(ctx, path, "POST", p.Body, true)
	if e != nil {
		var rejected *APIError
		if errors.As(e, &rejected) && rejected.Status >= 400 && rejected.Status < 500 && rejected.Status != 401 && rejected.Status != 403 && rejected.Status != 408 && rejected.Status != 429 {
			p.Rejection = rejected
			if saveErr := c.store.write(file, p); saveErr != nil {
				return nil, saveErr
			}
		}
		return nil, e
	}
	if !validMachineAdmission(project, action, target, data, extra) {
		return nil, errors.New("invalid machine admission; retry the same request name")
	}
	p.Response = data
	if e = c.store.write(file, p); e != nil {
		return nil, errors.New("response received but persistence failed; retry the same request name")
	}
	if mode == mutationFreshLaunch {
		// validMachineAdmission above already rejects duplicate keys, aliases
		// and non-boolean replay flags. Machines may omit the flag in legacy
		// replies, which cannot establish eligibility for a fresh launch.
		var result struct {
			Replayed *bool `json:"replayed"`
		}
		if json.Unmarshal(data, &result) != nil || result.Replayed == nil || *result.Replayed {
			return nil, errors.New("fresh launch unconfirmed; reconcile the retained request")
		}
	}
	return data, nil
}

// AdmissionPendingError proves this lifecycle request was not admitted. The
// durable request file and idempotency key remain unchanged for a bounded retry.
type AdmissionPendingError struct{}

func (*AdmissionPendingError) Error() string { return "exec_retirement_pending: not_admitted" }

func retirementNonAdmission(data []byte) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		token, err = d.Token()
		if err != nil {
			return false
		}
		key, ok := token.(string)
		if !ok || fields[key] != nil {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		fields[key] = value
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') || len(fields) != 3 {
		return false
	}
	if _, err = d.Token(); err != io.EOF {
		return false
	}
	var code, status string
	var retry bool
	return json.Unmarshal(fields["error"], &code) == nil && code == "exec_retirement_pending" && json.Unmarshal(fields["admission_status"], &status) == nil && status == "not_admitted" && json.Unmarshal(fields["retryable"], &retry) == nil && retry
}

// LoginExpiresAt is when the current login expires (zero without one). It is
// not a secret; a caller uses it to start long work only on a login that
// outlives it.
func (c *Client) LoginExpiresAt() time.Time { return c.session.ExpiresAt }
