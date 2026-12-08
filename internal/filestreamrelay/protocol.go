// Package filestreamrelay owns independent file transfer control/data slots.
package filestreamrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/executiongrant"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/coder/websocket"
	"io"
	"net"
)

const ControlProtocol = "agents-cloud-node-file-stream-v2"
const DataProtocol = "agents-cloud-node-file-data-v2"
const BrowserProtocol = "agents-cloud-file-stream-v2"
const MaxControl = 16 << 10
const MaxWarmControl = 128 << 10

var ErrUnavailable = errors.New("file stream unavailable")

// ErrCapacity is the open refusal the node typed noderelay.RefusalCapacity
// (the stream's project holds its node relay share). It wraps ErrUnavailable.
var ErrCapacity = fmt.Errorf("%w: project relay share", ErrUnavailable)

type Operation struct {
	Action     string         `json:"action"`
	Command    fs.Command     `json:"command"`
	Descriptor *fs.Descriptor `json:"descriptor,omitempty"`
}

func Scope(action string) string {
	switch action {
	case "prepare":
		return executiongrant.FileStreamPrepareScope
	case "write":
		return executiongrant.FileStreamWriteScope
	case "read":
		return executiongrant.FileStreamReadScope
	case "commit":
		return executiongrant.FileStreamCommitScope
	case "lookup":
		return executiongrant.FileStreamLookupScope
	case "release":
		return executiongrant.FileStreamReleaseScope
	}
	return ""
}

type WarmOperation struct {
	Action  string         `json:"action"`
	Cleanup fs.WarmCleanup `json:"cleanup"`
}

func WarmScope(action string) string {
	switch action {
	case "lookup":
		return executiongrant.FileStreamWarmLookupScope
	case "release":
		return executiongrant.FileStreamWarmReleaseScope
	}
	return ""
}

type Request struct {
	WarmCleanup *WarmOperation       `json:"warm_cleanup,omitempty"`
	ID          string               `json:"id"`
	Sequence    uint64               `json:"sequence"`
	Discovery   *fs.Discovery        `json:"discovery,omitempty"`
	Operation   *Operation           `json:"operation,omitempty"`
	Open        *Operation           `json:"open,omitempty"`
	Renew       *Operation           `json:"renew,omitempty"`
	Close       string               `json:"close,omitempty"`
	Nonce       string               `json:"nonce,omitempty"`
	Grant       executiongrant.Grant `json:"grant"`
}
type Response struct {
	ID            string              `json:"id"`
	RequestSHA256 string              `json:"request_sha256"`
	OK            bool                `json:"ok"`
	Discovery     *fs.DiscoveryResult `json:"discovery,omitempty"`
	Status        *fs.Status          `json:"status,omitempty"`
	// Refusal types a refused open (noderelay.RefusalCapacity); sent only on
	// connections whose upgrade carried noderelay.RefusalsHeader.
	Refusal string `json:"refusal,omitempty"`
}
type DataHello struct {
	Nonce         string `json:"nonce"`
	AttachmentID  string `json:"attachment_id"`
	RequestSHA256 string `json:"request_sha256"`
}

func (q Request) Binding() (string, string, error) {
	n := 0
	node, hash := "", ""
	var e error
	if q.WarmCleanup != nil {
		n++
		node = q.WarmCleanup.Cleanup.Target.NodeID
		hash, e = executiongrant.FileStreamWarmRequestSHA256(WarmScope(q.WarmCleanup.Action), q.WarmCleanup.Cleanup, q.Grant.Payload.ExpiresAt)
	}
	if q.Discovery != nil {
		n++
		node = q.Discovery.NodeID
		hash, e = q.Discovery.SHA256()
	}
	for _, o := range []*Operation{q.Operation, q.Open, q.Renew} {
		if o != nil {
			n++
			node = o.Command.NodeID
			hash, e = executiongrant.FileStreamRequestSHA256(Scope(o.Action), o.Command, o.Descriptor, q.Grant.Payload.ExpiresAt)
			if q.Open == o || q.Renew == o {
				if o.Action != "write" && o.Action != "read" {
					return "", "", ErrUnavailable
				}
			}
		}
	}
	if q.Close != "" {
		n++
		hash = q.Close
	}
	if n != 1 || e != nil || len(q.ID) != 32 || q.Sequence == 0 || q.Open != nil && len(q.Nonce) != 64 || q.Open == nil && q.Nonce != "" {
		return "", "", ErrUnavailable
	}
	return node, hash, nil
}
func ReadJSON(ctx context.Context, c *websocket.Conn, v any) error {
	c.SetReadLimit(MaxWarmControl)
	kind, b, e := c.Read(ctx)
	if e != nil {
		return e
	}
	return decodeJSON(kind, b, v)
}

// decodeJSON is the strict control decoder behind ReadJSON, separate from the
// socket so that it can be fuzzed (SEC-14).
func decodeJSON(kind websocket.MessageType, b []byte, v any) error {
	if kind != websocket.MessageText || len(b) > MaxWarmControl {
		return ErrUnavailable
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		return ErrUnavailable
	}
	if len(b) > controlLimit(v) {
		return ErrUnavailable
	}
	return nil
}
func controlLimit(v any) int {
	switch q := v.(type) {
	case Request:
		if q.WarmCleanup != nil {
			return MaxWarmControl
		}
	case *Request:
		if q.WarmCleanup != nil {
			return MaxWarmControl
		}
	}
	return MaxControl
}
func WriteJSON(ctx context.Context, c *websocket.Conn, v any) error {
	b, e := json.Marshal(v)
	if e != nil || len(b) > controlLimit(v) {
		return ErrUnavailable
	}
	return c.Write(ctx, websocket.MessageText, b)
}

// Reuses bounded binary framing/pacing code, never desktop brokers or slots.
func Stream(ctx context.Context, c *websocket.Conn) net.Conn { return desktoprelay.Stream(ctx, c) }
func Copy(ctx context.Context, a, b net.Conn) error          { return desktoprelay.Copy(ctx, a, b) }
