package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/desktoprelay"
)

// AndroidActionInput is the bounded typed Android action body. It carries no
// argv, shell, ADB option or transport: the server rejects unknown fields.
type AndroidActionInput struct {
	Key          string              `json:"key"`
	Action       string              `json:"action"`
	Binding      *androidops.Binding `json:"binding,omitempty"`
	TransferID   string              `json:"transfer_id,omitempty"`
	Package      string              `json:"package,omitempty"`
	Text         string              `json:"text,omitempty"`
	Orientation  string              `json:"orientation,omitempty"`
	DisplayEpoch string              `json:"display_epoch,omitempty"`
}

func androidPath(project, machine string) (string, error) {
	if !identifier.MatchString(project) || !identifier.MatchString(machine) {
		return "", errors.New("project and machine identifiers required")
	}
	return "/v1/projects/" + url.PathEscape(project) + "/machines/" + url.PathEscape(machine), nil
}

// AndroidAction admits one typed Android action under the caller's key. The
// response is the server's admission; it is not evidence of completion. A
// lost reply must be resolved by reading the operation, never by resubmitting
// with a different key.
func (c *Client) AndroidAction(ctx context.Context, project, machine string, in AndroidActionInput) (json.RawMessage, error) {
	if e := c.authenticated(); e != nil {
		return nil, e
	}
	base, e := androidPath(project, machine)
	if e != nil || len(in.Key) < 16 || len(in.Key) > 128 || in.Action == "" {
		return nil, errors.New("invalid Android action request")
	}
	body, _ := json.Marshal(in)
	data, _, e := c.request(ctx, base+"/android/actions", "POST", body, true)
	return data, e
}

// AndroidOperation reads a session-bound typed Android operation.
func (c *Client) AndroidOperation(ctx context.Context, project, machine, id string) (json.RawMessage, error) {
	base, e := androidPath(project, machine)
	if e != nil || !identifier.MatchString(id) {
		return nil, errors.New("invalid Android operation identity")
	}
	data, _, e := c.request(ctx, base+"/android/actions/"+url.PathEscape(id), "GET", nil, true)
	return data, e
}

// CreateDesktop requests a view or control desktop session; Android sessions
// receive the signed native Android policy for the requested orientation.
func (c *Client) CreateDesktop(ctx context.Context, project, machine, key, mode, orientation string) (json.RawMessage, error) {
	base, e := androidPath(project, machine)
	if e != nil || len(key) < 16 || len(key) > 128 || (mode != "view" && mode != "control") {
		return nil, errors.New("invalid desktop request")
	}
	body, _ := json.Marshal(struct {
		Key         string `json:"key"`
		Mode        string `json:"mode"`
		Orientation string `json:"orientation,omitempty"`
	}{key, mode, orientation})
	data, _, e := c.request(ctx, base+"/desktops", "POST", body, true)
	return data, e
}

// GetDesktop reads one desktop session record.
func (c *Client) GetDesktop(ctx context.Context, project, machine, id string) (json.RawMessage, error) {
	base, e := androidPath(project, machine)
	if e != nil || !identifier.MatchString(id) {
		return nil, errors.New("invalid desktop identity")
	}
	data, _, e := c.request(ctx, base+"/desktops/"+url.PathEscape(id), "GET", nil, true)
	return data, e
}

// RevokeDesktop closes a desktop session and invalidates its attachment.
func (c *Client) RevokeDesktop(ctx context.Context, project, machine, id string) (json.RawMessage, error) {
	base, e := androidPath(project, machine)
	if e != nil || !identifier.MatchString(id) {
		return nil, errors.New("invalid desktop identity")
	}
	data, _, e := c.request(ctx, base+"/desktops/"+url.PathEscape(id), "DELETE", nil, true)
	return data, e
}

// AttachDesktop issues a one-use ticket and returns the raw RFB byte stream of
// the gateway-enforced attachment. The caller owns and must close the stream.
func (c *Client) AttachDesktop(ctx context.Context, project, machine, id string) (net.Conn, error) {
	base, e := androidPath(project, machine)
	if e != nil || !identifier.MatchString(id) {
		return nil, errors.New("invalid desktop identity")
	}
	path := base + "/desktops/" + url.PathEscape(id)
	raw, _, e := c.request(ctx, path+"/tickets", "POST", []byte("{}"), true)
	if e != nil {
		return nil, e
	}
	var ticket struct {
		Ticket    string    `json:"ticket"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if json.Unmarshal(raw, &ticket) != nil || ticket.Ticket == "" || !time.Now().Before(ticket.ExpiresAt) {
		return nil, errors.New("invalid desktop ticket")
	}
	headers := http.Header{}
	headers.Set("Origin", c.cfg.Origin)
	headers.Set("Cookie", (&http.Cookie{Name: c.cookieName(), Value: c.session.Cookie}).String())
	client := *c.http
	client.Timeout = 0
	origin := strings.Replace(strings.Replace(c.cfg.Origin, "https://", "wss://", 1), "http://", "ws://", 1)
	ws, response, e := websocket.Dial(ctx, origin+path+"/attach", &websocket.DialOptions{HTTPClient: &client, HTTPHeader: headers, Subprotocols: []string{desktoprelay.BrowserProtocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		if refused := attachRefusal(response); refused != nil {
			return nil, refused
		}
		return nil, errors.New("desktop attachment connection failed")
	}
	if ws.Subprotocol() != desktoprelay.BrowserProtocol {
		ws.CloseNow()
		return nil, errors.New("desktop protocol differs")
	}
	first, _ := json.Marshal(struct {
		Ticket string `json:"ticket"`
	}{ticket.Ticket})
	if e = ws.Write(ctx, websocket.MessageText, first); e != nil {
		ws.CloseNow()
		return nil, errors.New("desktop ticket delivery failed")
	}
	stream := websocket.NetConn(context.WithoutCancel(ctx), ws, websocket.MessageBinary)
	ws.SetReadLimit(1 << 20)
	return stream, nil
}

// ProbeAdmission sends one authenticated POST that the caller expects the
// server to refuse, and returns the server's typed rejection. It exists for
// acceptance negative checks only: it persists nothing, never retries and
// reports an accepted request as an error so a caller cannot mistake it for
// a refusal. The path must be a project-scoped API path.
func (c *Client) ProbeAdmission(ctx context.Context, path string, body []byte) (*APIError, error) {
	if e := c.authenticated(); e != nil {
		return nil, e
	}
	if !strings.HasPrefix(path, "/v1/projects/") || strings.Contains(path, "..") || strings.ContainsAny(path, "?#") || !json.Valid(body) || bytes.Contains(body, []byte("\x00")) {
		return nil, errors.New("invalid probe request")
	}
	_, _, e := c.request(ctx, path, "POST", body, true)
	var rejected *APIError
	if errors.As(e, &rejected) {
		return rejected, nil
	}
	if e != nil {
		return nil, e
	}
	return nil, errors.New("probe request was accepted")
}

// ProbeRead performs one authenticated GET expected to be refused and returns
// the typed rejection; a successful read is reported as an error.
func (c *Client) ProbeRead(ctx context.Context, path string) (*APIError, error) {
	if e := c.authenticated(); e != nil {
		return nil, e
	}
	if !strings.HasPrefix(path, "/v1/projects/") || strings.Contains(path, "..") || strings.ContainsAny(path, "?#") {
		return nil, errors.New("invalid probe request")
	}
	_, _, e := c.request(ctx, path, "GET", nil, true)
	var rejected *APIError
	if errors.As(e, &rejected) {
		return rejected, nil
	}
	if e != nil {
		return nil, e
	}
	return nil, errors.New("probe read was accepted")
}

// attachRefusal types a gateway refusal of the attach upgrade (for example
// 429 desktop_capacity when a stream pool is full). Only a complete 4xx JSON
// refusal with a well-formed code is typed; anything else stays a transport
// failure whose outcome is unknown.
func attachRefusal(response *http.Response) *APIError {
	if response == nil || response.StatusCode < 400 || response.StatusCode >= 500 || response.Body == nil {
		return nil
	}
	const limit = 1024
	data, e := io.ReadAll(io.LimitReader(response.Body, limit+1))
	var fields map[string]json.RawMessage
	var code string
	if e != nil || len(data) > limit || !uniqueKeys(data) || json.Unmarshal(data, &fields) != nil ||
		json.Unmarshal(fields["error"], &code) != nil || !codePattern.MatchString(code) {
		return nil
	}
	refused := &APIError{Status: response.StatusCode, Code: code}
	// Only the desktop stream pool emits this exact two-field response.
	// Keep other typed refusals usable without attributing a pool bound.
	if refused.Status == http.StatusTooManyRequests && code == "desktop_capacity" && len(fields) == 2 {
		var scope string
		if json.Unmarshal(fields["scope"], &scope) == nil {
			switch scope {
			case "global", "project", "user":
				refused.DesktopCapacityScope = scope
			}
		}
	}
	return refused
}
