package guestexec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const MaxRetirementEntries = 64
const MaxRetirementBytes = 65536

// RetirementEntry describes an original terminal result, never an expiry tombstone.
type RetirementEntry struct {
	ExecID            string    `json:"exec_id"`
	CommandSHA256     string    `json:"command_sha256"`
	StartOperationID  string    `json:"start_operation_id"`
	RequestWindowUnix int64     `json:"request_window_unix"`
	ExpiresAt         time.Time `json:"expires_at"`
	ResultSHA256      string    `json:"result_sha256"`
	Status            string    `json:"status"`
}

// RetirementCommand is immutable across authorization renewal and response loss.
// Sequence and rejection floor belong to the stable helper owner, not a VM generation.
type RetirementCommand struct {
	RetiredBefore        uint64            `json:"retired_before"`
	Version              int               `json:"version"`
	RetirementID         string            `json:"retirement_id"`
	OwnerOperationID     string            `json:"owner_operation_id"`
	NodeID               string            `json:"node_id"`
	NodeGenerationSHA256 string            `json:"node_generation_sha256"`
	Sequence             uint64            `json:"sequence"`
	RejectThroughUnix    int64             `json:"reject_through_unix"`
	Entries              []RetirementEntry `json:"entries"`
}
type RetirementReceipt struct {
	RetiredCount      uint64    `json:"retired_count"`
	Version           int       `json:"version"`
	RetirementID      string    `json:"retirement_id"`
	CommandSHA256     string    `json:"command_sha256"`
	OwnerOperationID  string    `json:"owner_operation_id"`
	Sequence          uint64    `json:"sequence"`
	RejectThroughUnix int64     `json:"reject_through_unix"`
	CompletedAt       time.Time `json:"completed_at"`
}

func (c RetirementCommand) Validate() error {
	if c.RetiredBefore > 1<<53 || uint64(len(c.Entries)) > (1<<53)-c.RetiredBefore || (c.Sequence == 1 && c.RetiredBefore != 0) || (c.Sequence > 1 && c.RetiredBefore < c.Sequence-1) || c.Version != 1 || !idPattern.MatchString(c.RetirementID) || !idPattern.MatchString(c.OwnerOperationID) || !nodePattern.MatchString(c.NodeID) || !hashPattern.MatchString(c.NodeGenerationSHA256) || c.Sequence == 0 || c.Sequence > 1<<53 || c.RejectThroughUnix < 1577836800 || c.RejectThroughUnix >= 4102444800 || len(c.Entries) == 0 || len(c.Entries) > MaxRetirementEntries {
		return ErrInvalid
	}
	previous := ""
	for _, e := range c.Entries {
		if !idPattern.MatchString(e.ExecID) || e.ExecID <= previous || !hashPattern.MatchString(e.CommandSHA256) || !idPattern.MatchString(e.StartOperationID) || e.RequestWindowUnix < 1577836800 || e.RequestWindowUnix > c.RejectThroughUnix || e.ExpiresAt.IsZero() || e.ExpiresAt.Before(time.Unix(e.RequestWindowUnix, 0)) || e.ExpiresAt.After(time.Unix(e.RequestWindowUnix, 0).Add(10*time.Minute)) || !hashPattern.MatchString(e.ResultSHA256) || e.Status != "completed" {
			return ErrInvalid
		}
		previous = e.ExecID
	}
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > MaxRetirementBytes {
		return ErrInvalid
	}
	return nil
}
func (c RetirementCommand) SHA256() (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	c.Entries = append([]RetirementEntry(nil), c.Entries...)
	for i := range c.Entries {
		c.Entries[i].ExpiresAt = c.Entries[i].ExpiresAt.UTC()
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
func (r RetirementReceipt) ValidateFor(c RetirementCommand) error {
	h, e := c.SHA256()
	if e != nil {
		return e
	}
	if r.RetiredCount != c.RetiredBefore+uint64(len(c.Entries)) || r.Version != 1 || r.RetirementID != c.RetirementID || r.CommandSHA256 != h || r.OwnerOperationID != c.OwnerOperationID || r.Sequence != c.Sequence || r.RejectThroughUnix != c.RejectThroughUnix || r.CompletedAt.IsZero() {
		return ErrInvalid
	}
	return nil
}

// ResultSHA256 binds the original full result before private output expiration.
func ResultSHA256(r Result) (string, error) {
	r.StartedAt = r.StartedAt.UTC()
	r.CompletedAt = r.CompletedAt.UTC()
	raw, e := json.Marshal(r)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
