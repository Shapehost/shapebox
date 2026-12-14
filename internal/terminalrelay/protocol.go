// Package terminalrelay provides a bounded, memory-only node terminal relay.
package terminalrelay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"io"
	"regexp"
)

const MaxMessageBytes = 64 << 10
const Subprotocol = "shapebox-node-terminal-v1"

var ErrInvalid = errors.New("invalid terminal relay message")
var ErrUnavailable = errors.New("terminal relay unavailable")
var ErrUnknown = errors.New("terminal relay outcome unknown")
var ErrBusy = errors.New("terminal relay busy")
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var correlation = regexp.MustCompile(`^[0-9a-f]{32}$`)

type Request struct {
	Sequence  uint64               `json:"sequence"`
	Version   int                  `json:"version"`
	ID        string               `json:"id"`
	Discovery *guestpty.Discovery  `json:"discovery,omitempty"`
	PTY       *guestpty.Request    `json:"pty,omitempty"`
	Grant     executiongrant.Grant `json:"grant"`
}
type Response struct {
	Version   int                       `json:"version"`
	ID        string                    `json:"id"`
	Discovery *guestpty.DiscoveryResult `json:"discovery,omitempty"`
	PTY       *guestpty.Result          `json:"pty,omitempty"`
	ErrorCode string                    `json:"error_code,omitempty"`
}

func (r Request) Validate() error {
	if r.Sequence == 0 || r.Version != 1 || !correlation.MatchString(r.ID) || (r.Discovery == nil) == (r.PTY == nil) {
		return ErrInvalid
	}
	if r.Discovery != nil && r.Discovery.Validate() != nil {
		return ErrInvalid
	}
	if r.PTY != nil && r.PTY.Validate() != nil {
		return ErrInvalid
	}
	if !grantMatches(r) {
		return ErrInvalid
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) > MaxMessageBytes {
		return ErrInvalid
	}
	return nil
}
func (r Response) ValidateFor(q Request) error {
	if q.Validate() != nil || r.Version != 1 || r.ID != q.ID {
		return ErrInvalid
	}
	if r.ErrorCode != "" {
		if r.Discovery != nil || r.PTY != nil {
			return ErrInvalid
		}
		switch r.ErrorCode {
		case "unavailable", "unknown", "busy":
		default:
			return ErrInvalid
		}
	} else {
		if q.Discovery != nil {
			if r.Discovery == nil || r.PTY != nil || r.Discovery.ValidateFor(*q.Discovery) != nil {
				return ErrInvalid
			}
		} else if r.PTY == nil || r.Discovery != nil || r.PTY.ValidateFor(*q.PTY) != nil {
			return ErrInvalid
		}
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) > MaxMessageBytes {
		return ErrInvalid
	}
	return nil
}
func read(ctx context.Context, c *websocket.Conn, v any) error {
	c.SetReadLimit(MaxMessageBytes)
	kind, b, e := c.Read(ctx)
	if e != nil {
		return e
	}
	return decode(kind, b, v)
}

// decode is the strict message decoder behind read, separate from the socket
// so that it can be fuzzed (SEC-14).
func decode(kind websocket.MessageType, b []byte, v any) error {
	if kind != websocket.MessageText || len(b) > MaxMessageBytes {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		return ErrInvalid
	}
	return nil
}
func ReadRequest(ctx context.Context, c *websocket.Conn) (Request, error) {
	var r Request
	e := read(ctx, c, &r)
	if e == nil {
		e = r.Validate()
	}
	return r, e
}
func ReadResponse(ctx context.Context, c *websocket.Conn) (Response, error) {
	var r Response
	e := read(ctx, c, &r)
	if e == nil && (r.Version != 1 || !correlation.MatchString(r.ID)) {
		e = ErrInvalid
	}
	return r, e
}
func write(ctx context.Context, c *websocket.Conn, v any) error {
	b, e := json.Marshal(v)
	if e != nil || len(b) > MaxMessageBytes {
		return ErrInvalid
	}
	return c.Write(ctx, websocket.MessageText, b)
}
func WriteRequest(ctx context.Context, c *websocket.Conn, r Request) error {
	if r.Validate() != nil {
		return ErrInvalid
	}
	return write(ctx, c, r)
}
func WriteResponse(ctx context.Context, c *websocket.Conn, r Response) error {
	if r.Version != 1 || !correlation.MatchString(r.ID) {
		return ErrInvalid
	}
	return write(ctx, c, r)
}

func grantMatches(r Request) bool {
	p := r.Grant.Payload
	if p.FileOperationID != "" || p.ExecOperationID != "" || p.StopOperationID != "" || p.DeleteOperationID != "" ||
		p.PreviewRouteID != "" || p.PreviewAttachmentID != "" || p.DesktopSessionID != "" || p.DesktopAttachmentID != "" || p.FileTransferID != "" {
		return false
	}
	signature, e := base64.RawURLEncoding.DecodeString(r.Grant.Signature)
	if e != nil || len(signature) != 64 || base64.RawURLEncoding.EncodeToString(signature) != r.Grant.Signature || p.Version != 1 || !digest.MatchString(p.KeyID) || p.IssuedAt.IsZero() || !p.ExpiresAt.After(p.IssuedAt) || p.ExpiresAt.Sub(p.IssuedAt) > executiongrant.MaxLifetime {
		return false
	}
	if r.Discovery != nil {
		c := r.Discovery
		h, e := c.SHA256()
		return e == nil && p.Scope == executiongrant.PTYDiscoveryScope && p.PTYSessionID == "" && p.CommandSHA256 == h && p.NodeID == c.NodeID && p.NodeGenerationSHA256 == c.NodeGenerationSHA256 && p.OperationID == c.StartOperationID
	}
	c := r.PTY
	h, e := c.SHA256()
	return e == nil && p.Scope == executiongrant.PTYScope && p.PTYSessionID == c.Identity.SessionID && p.CommandSHA256 == h && p.NodeID == c.Identity.NodeID && p.NodeGenerationSHA256 == c.Identity.NodeGenerationSHA256 && p.OperationID == c.Identity.StartOperationID
}
