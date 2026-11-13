package guestprotocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
)

const ShutdownCapability = "shutdown-v1"

var shutdownID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var shutdownHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
var shutdownBoot = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type ShutdownRequest struct {
	Version            int    `json:"version"`
	StopOperationID    string `json:"stop_operation_id"`
	StartOperationID   string `json:"start_operation_id"`
	StartCommandSHA256 string `json:"start_command_sha256"`
	GuestBootID        string `json:"guest_boot_id"`
	AgentEpoch         string `json:"agent_epoch"`
}

func (r ShutdownRequest) Valid() bool {
	return r.Version == 1 && shutdownID.MatchString(r.StopOperationID) && shutdownID.MatchString(r.StartOperationID) && r.StopOperationID != r.StartOperationID && shutdownHash.MatchString(r.StartCommandSHA256) && shutdownBoot.MatchString(r.GuestBootID) && shutdownID.MatchString(r.AgentEpoch)
}
func (r ShutdownRequest) SHA256() string {
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Synced means completed guest syncfs calls before requesting systemd poweroff.
// This acknowledgement does not prove poweroff, a clean filesystem or application consistency.
type ShutdownResult struct {
	Version          int    `json:"version"`
	RequestSHA256    string `json:"request_sha256"`
	StopOperationID  string `json:"stop_operation_id"`
	StartOperationID string `json:"start_operation_id"`
	GuestBootID      string `json:"guest_boot_id"`
	AgentEpoch       string `json:"agent_epoch"`
	Accepted         bool   `json:"accepted"`
	Drained          bool   `json:"drained"`
	Synced           bool   `json:"synced"`
}

func (r ShutdownResult) ValidateFor(q ShutdownRequest) error {
	if !q.Valid() || r.Version != 1 || r.RequestSHA256 != q.SHA256() || r.StopOperationID != q.StopOperationID || r.StartOperationID != q.StartOperationID || r.GuestBootID != q.GuestBootID || r.AgentEpoch != q.AgentEpoch || !r.Accepted || !r.Drained || !r.Synced {
		return errors.New("invalid shutdown acknowledgement")
	}
	return nil
}
