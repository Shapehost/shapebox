// Package labnetwork implements the bounded, authenticated witness protocol for
// disposable network reliability tests. Payloads are deterministic and nonsecret.
package labnetwork

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	ExchangePath               = "/v1/exchange"
	AuthorizationScheme        = "AC-HMAC-SHA256"
	AuthScheme                 = AuthorizationScheme
	MaxPayloadBytes            = 65536
	DefaultPayloadBytes        = 32768
	MaxWireBytes               = 131072
	MaxSequenceLimit    uint64 = 200000
)

var ErrProtocol = errors.New("invalid lab network protocol")

type ExchangeRequest struct {
	Version       int    `json:"version"`
	RunID         string `json:"run_id"`
	Sequence      uint64 `json:"sequence"`
	Payload       []byte `json:"payload"`
	PayloadSHA256 string `json:"payload_sha256"`
}

type ExchangeResponse struct {
	Version        int       `json:"version"`
	RunID          string    `json:"run_id"`
	Sequence       uint64    `json:"sequence"`
	PayloadSHA256  string    `json:"payload_sha256"`
	Response       []byte    `json:"response"`
	ResponseSHA256 string    `json:"response_sha256"`
	CommittedAt    time.Time `json:"committed_at"`
	MAC            string    `json:"mac"`
}

func validHex(s string, n int) bool {
	if len(s) != n || strings.ToLower(s) != s {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func validRun(s string) bool    { return validHex(s, 32) }
func digest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }

// DeterministicPayload is identical on both sides of the fixture. It is not
// random application data and carries no confidentiality claim.
func DeterministicPayload(runID string, sequence uint64, direction string, size int) ([]byte, error) {
	if !validRun(runID) || sequence == 0 || sequence > MaxSequenceLimit || (direction != "request" && direction != "response") || size < 1 || size > MaxPayloadBytes {
		return nil, ErrProtocol
	}
	out := make([]byte, size)
	for off, block := 0, 0; off < size; block++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("agents-cloud-lab-network-payload-v1\n%s\n%d\n%s\n%d\n%d\n", runID, sequence, direction, size, block)))
		off += copy(out[off:], sum[:])
	}
	return out, nil
}
func NewRequest(runID string, sequence uint64, size int) (ExchangeRequest, error) {
	p, e := DeterministicPayload(runID, sequence, "request", size)
	if e != nil {
		return ExchangeRequest{}, e
	}
	return ExchangeRequest{Version: 1, RunID: runID, Sequence: sequence, Payload: p, PayloadSHA256: digest(p)}, nil
}
func validateRequest(r ExchangeRequest) error {
	if r.Version != 1 || !validHex(r.PayloadSHA256, 64) || r.PayloadSHA256 != digest(r.Payload) {
		return ErrProtocol
	}
	expected, e := DeterministicPayload(r.RunID, r.Sequence, "request", len(r.Payload))
	if e != nil || !hmac.Equal(expected, r.Payload) {
		return ErrProtocol
	}
	return nil
}
func requestIdentity(r ExchangeRequest) ([]byte, error) {
	if e := validateRequest(r); e != nil {
		return nil, e
	}
	return json.Marshal(struct {
		Domain, Method, Path string
		Version              int
		RunID                string
		Sequence             uint64
		Bytes                int
		PayloadSHA256        string
	}{"agents-cloud-lab-network-request-v1", "POST", ExchangePath, r.Version, r.RunID, r.Sequence, len(r.Payload), r.PayloadSHA256})
}
func mac(secret, message []byte) (string, error) {
	if len(secret) != 32 {
		return "", ErrProtocol
	}
	h := hmac.New(sha256.New, secret)
	h.Write(message)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RequestMAC binds the fixed HTTP method/path and every payload identity field.
// The credential itself is never sent over the transport.
func RequestMAC(r ExchangeRequest, secret []byte) (string, error) {
	b, e := requestIdentity(r)
	if e != nil {
		return "", e
	}
	return mac(secret, b)
}
func responseMAC(q ExchangeRequest, r ExchangeResponse, secret []byte) (string, error) {
	identity, e := requestIdentity(q)
	if e != nil {
		return "", e
	}
	b, e := json.Marshal(struct {
		Domain, RequestSHA256         string
		Version                       int
		RunID                         string
		Sequence                      uint64
		Bytes                         int
		PayloadSHA256, ResponseSHA256 string
		CommittedAt                   time.Time
	}{"agents-cloud-lab-network-response-v1", digest(identity), r.Version, r.RunID, r.Sequence, len(r.Response), r.PayloadSHA256, r.ResponseSHA256, r.CommittedAt})
	if e != nil {
		return "", ErrProtocol
	}
	return mac(secret, b)
}
func ValidateResponse(q ExchangeRequest, r ExchangeResponse, secret []byte) error {
	if e := validateRequest(q); e != nil {
		return e
	}
	if r.Version != 1 || r.RunID != q.RunID || r.Sequence != q.Sequence || r.PayloadSHA256 != q.PayloadSHA256 || len(r.Response) != len(q.Payload) || !validHex(r.ResponseSHA256, 64) || digest(r.Response) != r.ResponseSHA256 || r.CommittedAt.IsZero() || r.CommittedAt.Location() != time.UTC || !validHex(r.MAC, 64) {
		return ErrProtocol
	}
	expected, e := DeterministicPayload(q.RunID, q.Sequence, "response", len(q.Payload))
	if e != nil || !hmac.Equal(expected, r.Response) {
		return ErrProtocol
	}
	signature, e := responseMAC(q, r, secret)
	if e != nil || !hmac.Equal([]byte(signature), []byte(r.MAC)) {
		return ErrProtocol
	}
	return nil
}
