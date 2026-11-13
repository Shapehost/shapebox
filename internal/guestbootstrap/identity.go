// Package guestbootstrap defines the host-controlled, immutable early-boot gate.
// This is guest initialization, never authority for access to host resources.
package guestbootstrap

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

const Version = 1
const MaxPayloadBytes = 2048

var identifier = regexp.MustCompile(`^[0-9a-f]{32}$`)
var noncePattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type RestoreIdentity struct {
	Version     int    `json:"version"`
	SnapshotID  string `json:"snapshot_id"`
	MachineID   string `json:"machine_id"`
	OperationID string `json:"operation_id"`
	Nonce       string `json:"nonce"`
}

func (r RestoreIdentity) Validate() error {
	if r.Version != Version || !identifier.MatchString(r.SnapshotID) || !identifier.MatchString(r.MachineID) || !identifier.MatchString(r.OperationID) || !noncePattern.MatchString(r.Nonce) {
		return errors.New("invalid restore identity")
	}
	return nil
}
func (r RestoreIdentity) Canonical() ([]byte, error) {
	if e := r.Validate(); e != nil {
		return nil, e
	}
	return json.Marshal(r)
}
func (r RestoreIdentity) SHA256() (string, error) {
	b, e := r.Canonical()
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}
func (r RestoreIdentity) KernelArgs() (string, error) {
	b, e := r.Canonical()
	if e != nil {
		return "", e
	}
	return "ac.boot=fork ac.fork=" + base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseKernelArgs accepts exactly one explicit mode. Missing or duplicate boot
// authority is never interpreted as normal boot.
func ParseKernelArgs(cmdline string) (*RestoreIdentity, error) {
	if len(cmdline) > 8192 {
		return nil, errors.New("oversized boot arguments")
	}
	mode, payload := "", ""
	modeCount, payloadCount := 0, 0
	for _, arg := range strings.Fields(cmdline) {
		if strings.HasPrefix(arg, "ac.boot=") {
			modeCount++
			mode = strings.TrimPrefix(arg, "ac.boot=")
		}
		if strings.HasPrefix(arg, "ac.fork=") {
			payloadCount++
			payload = strings.TrimPrefix(arg, "ac.fork=")
		}
	}
	if modeCount != 1 {
		return nil, errors.New("missing or duplicate boot mode")
	}
	if mode == "normal" && payloadCount == 0 {
		return nil, nil
	}
	if mode != "fork" || payloadCount != 1 || len(payload) > MaxPayloadBytes {
		return nil, errors.New("invalid fork boot arguments")
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(payload)
	if e != nil {
		return nil, errors.New("invalid fork encoding")
	}
	var r RestoreIdentity
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil {
		return nil, errors.New("invalid fork payload")
	}
	canonical, e := r.Canonical()
	if e != nil || string(canonical) != string(b) {
		return nil, errors.New("noncanonical fork payload")
	}
	return &r, nil
}
