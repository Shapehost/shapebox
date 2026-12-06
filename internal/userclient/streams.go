package userclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestpty"
	"github.com/coder/websocket"
)

// Browser stream subprotocols (docs/operator/stream-close-reasons.md).
const (
	TerminalProtocol   = "agents-cloud-terminal-v1"
	DesktopProtocol    = "agents-cloud-desktop-v1"
	FileStreamProtocol = "agents-cloud-file-stream-v2"
)

// StreamRefusedError is an HTTP answer to a stream upgrade: the gateway
// refused before the WebSocket opened (origin, cookie, authentication, rate
// limit, resource authorization or stream pool capacity). Code is the body's
// bounded error token, or empty.
type StreamRefusedError struct {
	Status int
	Code   string
}

func (e *StreamRefusedError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("stream refused before upgrade: %d %s", e.Status, e.Code)
	}
	return fmt.Sprintf("stream refused before upgrade: %d", e.Status)
}

// ErrStreamDial is a stream connection that failed without an HTTP answer.
var ErrStreamDial = errors.New("stream connection failed")

// ErrResuming is a terminal create the control plane answered with a wake in
// progress: the machine is resuming from a checkpoint. Retry the same key.
var ErrResuming = errors.New("machine is resuming; retry the same request")

// NewStreamKey returns a fresh idempotency key for a terminal or desktop
// create. Like the dashboard, a caller keeps it in memory and repeats the same
// key only to retry the same create after a lost reply.
func NewStreamKey() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	return hex.EncodeToString(b[:]), nil
}

func machinePath(project, machine, kind, id string) (string, error) {
	if !identifier.MatchString(project) || !identifier.MatchString(machine) || (id != "" && !identifier.MatchString(id)) {
		return "", errors.New("invalid stream identifiers")
	}
	p := "/v1/projects/" + project + "/machines/" + machine + "/" + kind
	if id != "" {
		p += "/" + id
	}
	return p, nil
}

// streamTicketRetryable matches the answers the dashboard retries for a
// terminal or desktop ticket: the node relay connection is being replaced, or
// the live relay did not answer the discovery in time.
func streamTicketRetryable(e error) bool {
	var rejected *APIError
	return errors.As(e, &rejected) && rejected.Status == http.StatusServiceUnavailable && (rejected.Code == "node_relay_reconnecting" || rejected.Code == "node_relay_timeout")
}

// ticket issues a stream ticket, repeating only the relay answers the
// dashboard repeats. The ticket is returned to the caller in this package only.
func (c *Client) ticket(ctx context.Context, path string, body []byte) (string, error) {
	for attempt := 0; ; attempt++ {
		raw, _, e := c.request(ctx, path, "POST", body, true)
		if e != nil {
			if attempt >= relayRetries || !streamTicketRetryable(e) {
				return "", e
			}
			timer := time.NewTimer(relayBackoff << attempt)
			select {
			case <-ctx.Done():
				timer.Stop()
				return "", e
			case <-timer.C:
			}
			continue
		}
		var issued struct {
			Ticket    string    `json:"ticket"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		if json.Unmarshal(raw, &issued) != nil || issued.Ticket == "" || len(issued.Ticket) > 256 || !time.Now().Before(issued.ExpiresAt) {
			return "", errors.New("invalid stream ticket")
		}
		return issued.Ticket, nil
	}
}

// dialStream opens an upgraded browser stream the way the dashboard does: the
// session cookie and Origin on the upgrade, exactly one subprotocol, then the
// ticket as the first text message. The ticket is not kept, logged or put in
// any error. A refusal before the upgrade returns *StreamRefusedError.
func (c *Client) dialStream(ctx context.Context, path, protocol, ticket string) (*websocket.Conn, error) {
	headers := http.Header{}
	headers.Set("Origin", c.cfg.Origin)
	headers.Set("Cookie", (&http.Cookie{Name: c.cookieName(), Value: c.session.Cookie}).String())
	// Reuse pinned TLS/redirect policy but not the metadata client's 20s timeout.
	client := *c.http
	client.Timeout = 0
	url := strings.Replace(strings.Replace(c.cfg.Origin, "https://", "wss://", 1), "http://", "ws://", 1) + path
	ws, response, e := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: &client, HTTPHeader: headers, Subprotocols: []string{protocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		if response != nil && response.StatusCode != http.StatusSwitchingProtocols && response.StatusCode != 0 {
			refused := &StreamRefusedError{Status: response.StatusCode}
			if response.Body != nil {
				var body struct {
					Error string `json:"error"`
				}
				if json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&body) == nil && codePattern.MatchString(body.Error) {
					refused.Code = body.Error
				}
				response.Body.Close()
			}
			return nil, refused
		}
		return nil, ErrStreamDial
	}
	if ws.Subprotocol() != protocol {
		ws.CloseNow()
		return nil, errors.New("stream protocol differs")
	}
	first, _ := json.Marshal(struct {
		Ticket string `json:"ticket"`
	}{ticket})
	if e = ws.Write(ctx, websocket.MessageText, first); e != nil {
		ws.CloseNow()
		return nil, errors.New("stream ticket delivery failed")
	}
	return ws, nil
}

// CreateTerminal admits a terminal session with key (see NewStreamKey). A
// machine resuming from a checkpoint answers ErrResuming.
func (c *Client) CreateTerminal(ctx context.Context, project, machine, key string, spec guestpty.OpenSpec) (string, error) {
	if e := c.authenticated(); e != nil {
		return "", e
	}
	path, e := machinePath(project, machine, "terminals", "")
	if e != nil {
		return "", e
	}
	if key == "" || len(key) > 256 || spec.Validate() != nil {
		return "", errors.New("invalid terminal request")
	}
	body, _ := json.Marshal(struct {
		Key      string            `json:"key"`
		OpenSpec guestpty.OpenSpec `json:"open_spec"`
	}{key, spec})
	raw, _, e := c.request(ctx, path, "POST", body, true)
	if e != nil {
		return "", e
	}
	var out struct {
		Terminal *struct {
			ID string `json:"id"`
		} `json:"terminal"`
		Status string `json:"status"`
	}
	if json.Unmarshal(raw, &out) != nil {
		return "", errors.New("invalid terminal response")
	}
	if out.Terminal == nil {
		if out.Status == "resuming" {
			return "", ErrResuming
		}
		return "", errors.New("invalid terminal response")
	}
	if !identifier.MatchString(out.Terminal.ID) {
		return "", errors.New("invalid terminal response")
	}
	return out.Terminal.ID, nil
}

// AttachTerminal issues a control ticket and opens the terminal stream. The
// caller owns the returned connection; the gateway's first message follows.
func (c *Client) AttachTerminal(ctx context.Context, project, machine, id string) (*websocket.Conn, error) {
	if e := c.authenticated(); e != nil {
		return nil, e
	}
	path, e := machinePath(project, machine, "terminals", id)
	if e != nil || id == "" {
		return nil, errors.New("invalid stream identifiers")
	}
	ticket, e := c.ticket(ctx, path+"/tickets", []byte(`{"mode":"control"}`))
	if e != nil {
		return nil, e
	}
	return c.dialStream(ctx, path+"/attach", TerminalProtocol, ticket)
}

// OpenDesktopStream issues a desktop ticket (repeating only the relay answers
// the dashboard repeats) and opens the RFB stream as a WebSocket, so a caller
// can read the gateway's typed close frame. AttachDesktop is the byte-stream
// form; CreateDesktop and RevokeDesktop manage the session.
func (c *Client) OpenDesktopStream(ctx context.Context, project, machine, id string) (*websocket.Conn, error) {
	if e := c.authenticated(); e != nil {
		return nil, e
	}
	path, e := machinePath(project, machine, "desktops", id)
	if e != nil || id == "" {
		return nil, errors.New("invalid stream identifiers")
	}
	ticket, e := c.ticket(ctx, path+"/tickets", []byte("{}"))
	if e != nil {
		return nil, e
	}
	return c.dialStream(ctx, path+"/attach", DesktopProtocol, ticket)
}

// AttachFileTransfer issues a ticket for a prepared transfer and opens its
// stream. StreamFileTransfer is the complete client; this lower step lets a
// load driver read the stream's close frame.
func (c *Client) AttachFileTransfer(ctx context.Context, project, machine string, t FileTransfer) (*websocket.Conn, error) {
	if e := c.authenticated(); e != nil {
		return nil, e
	}
	if e := validateTransfer(t, project, machine, t.ID); e != nil {
		return nil, e
	}
	path, e := transferPath(project, machine, t.ID)
	if e != nil {
		return nil, e
	}
	raw, e := c.idempotentRequest(ctx, path+"/tickets", "POST", []byte("{}"))
	if e != nil {
		return nil, e
	}
	var ticket struct {
		Ticket    string    `json:"ticket"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if json.Unmarshal(raw, &ticket) != nil || ticket.Ticket == "" || !time.Now().Before(ticket.ExpiresAt) {
		return nil, errors.New("invalid transfer ticket")
	}
	return c.dialStream(ctx, path+"/stream", FileStreamProtocol, ticket.Ticket)
}
