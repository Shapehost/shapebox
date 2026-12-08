package streamdriver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/userclient"
)

// documented is the gateway's typed close contract
// (docs/operator/stream-close-reasons.md, internal/httpapi/stream_close.go):
// a reason counts only with its documented code, as in the dashboard.
var documented = map[string]int{
	"session_ended":       4000,
	"idle_timeout":        4001,
	"invalid_message":     4002,
	"relay_ended":         4003,
	"unauthorized":        4401,
	"revoked":             4403,
	"attachment_busy":     4409,
	"ticket_expired":      4410,
	"ticket_used":         4411,
	"generation_mismatch": 4412,
	"session_unavailable": 4422,
	"capacity":            4429,
	"server_error":        4500,
	"node_unavailable":    4503,
	"node_timeout":        4504,
	"server_shutdown":     1001,
}

// DocumentedReasons returns the documented reason for each code.
func DocumentedReasons() map[int]string {
	out := make(map[int]string, len(documented))
	for reason, code := range documented {
		out[code] = reason
	}
	return out
}

// Close is how one stream ended, as the client observed it. Category is a
// bounded, non-secret token: the documented reason when the gateway sent a
// documented code and reason pair; "client_closed" when the driver ended the
// stream itself; "abnormal_1006" when the transport dropped without a close
// frame; "refused_http_<status>" when the gateway answered the upgrade over
// HTTP; "dial_failed" when the upgrade got no HTTP answer; "close_<code>" for any other close frame (including a documented code
// with a different reason). Reason is only ever a documented token.
type Close struct {
	Code     int    `json:"code,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Category string `json:"category"`
}

// Typed reports whether the close was a documented gateway reason.
func (c Close) Typed() bool { return documented[c.Category] != 0 && documented[c.Category] == c.Code }

// ClientClosed is the close of a stream the driver ended normally.
var ClientClosed = Close{Code: int(websocket.StatusNormalClosure), Category: "client_closed"}

// ReadClose classifies the error that ended a stream. It returns ok=false
// for an error that carries no close information (for example a local
// protocol check); callers then keep their own category.
func ReadClose(err error) (Close, bool) {
	if err == nil {
		return Close{}, false
	}
	var refused *userclient.StreamRefusedError
	if errors.As(err, &refused) {
		return Close{Code: refused.Status, Category: "refused_http_" + strconv.Itoa(refused.Status)}, true
	}
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		code := int(ce.Code)
		if want, ok := documented[ce.Reason]; ok && want == code {
			return Close{Code: code, Reason: ce.Reason, Category: ce.Reason}, true
		}
		return Close{Code: code, Category: fmt.Sprintf("close_%d", code)}, true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return Close{}, false
	}
	if errors.Is(err, userclient.ErrStreamDial) {
		return Close{Category: "dial_failed"}, true
	}
	// A read that ends without a close frame: EOF, a reset or a closed socket.
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return Close{Code: int(websocket.StatusAbnormalClosure), Category: "abnormal_1006"}, true
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return Close{Code: int(websocket.StatusAbnormalClosure), Category: "abnormal_1006"}, true
	}
	return Close{}, false
}
