package guestfilestreambridge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"time"
)

const Port = 1026
const MaxLease = 30 * time.Second

// Operation is a fixed protocol verb, never a path or guest command.
type Request struct {
	Version    int                         `json:"version"`
	Operation  string                      `json:"operation"`
	Discovery  *guestfilestream.Discovery  `json:"discovery,omitempty"`
	Command    *guestfilestream.Command    `json:"command,omitempty"`
	Descriptor *guestfilestream.Descriptor `json:"descriptor,omitempty"`
	ExpiresAt  time.Time                   `json:"expires_at"`
	Renew      bool                        `json:"renew,omitempty"`
	// Repair is set only by the "repair" operation: a local root operator's
	// journal diagnosis or repair (BRW-80), carrying no command or grant.
	Repair *guestfilestream.RepairRequest `json:"repair,omitempty"`
}

func (q Request) Validate() error {
	if q.Version != guestfilestream.Version || q.ExpiresAt.IsZero() || q.ExpiresAt.Location() != time.UTC {
		return guestfilestream.ErrInvalid
	}
	if q.Operation == "repair" {
		if q.Repair == nil || q.Repair.Validate() != nil || q.Discovery != nil || q.Command != nil || q.Descriptor != nil || q.Renew {
			return guestfilestream.ErrInvalid
		}
		return nil
	}
	if q.Repair != nil {
		return guestfilestream.ErrInvalid
	}
	if q.Operation == "discover" {
		if q.Discovery == nil || q.Discovery.Validate() != nil || q.Command != nil || q.Descriptor != nil || q.Renew {
			return guestfilestream.ErrInvalid
		}
		return nil
	}
	if q.Discovery != nil || q.Command == nil || q.Command.Validate() != nil {
		return guestfilestream.ErrInvalid
	}
	switch q.Operation {
	case "write", "commit":
		if q.Command.Action != guestfilestream.ActionPut || q.Descriptor == nil || !q.Descriptor.ValidFor(*q.Command) {
			return guestfilestream.ErrInvalid
		}
	case "read":
		if q.Command.Action != guestfilestream.ActionGet || q.Descriptor == nil || !q.Descriptor.ValidFor(*q.Command) {
			return guestfilestream.ErrInvalid
		}
	case "prepare", "lookup", "release":
		if q.Descriptor != nil {
			return guestfilestream.ErrInvalid
		}
	default:
		return guestfilestream.ErrInvalid
	}
	if q.Renew && q.Operation != "read" && q.Operation != "write" {
		return guestfilestream.ErrInvalid
	}
	return nil
}
func (q Request) SHA256() (string, error) {
	if e := q.Validate(); e != nil {
		return "", e
	}
	b, e := json.Marshal(q)
	if e != nil || len(b) > guestfilestream.MaxMetadataBytes {
		return "", guestfilestream.ErrInvalid
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

type Response struct {
	Version       int                              `json:"version"`
	RequestSHA256 string                           `json:"request_sha256"`
	Accepted      bool                             `json:"accepted"`
	Discovery     *guestfilestream.DiscoveryResult `json:"discovery,omitempty"`
	Status        *guestfilestream.Status          `json:"status,omitempty"`
	Repair        *guestfilestream.RepairReport    `json:"repair,omitempty"`
}

func (r Response) ValidFor(q Request) bool {
	h, e := q.SHA256()
	if e != nil || r.Version != guestfilestream.Version || r.RequestSHA256 != h || !r.Accepted {
		return false
	}
	if q.Operation == "repair" {
		return r.Repair != nil && r.Repair.ValidFor(*q.Repair) && r.Discovery == nil && r.Status == nil
	}
	if r.Repair != nil {
		return false
	}
	if q.Operation == "discover" {
		return r.Discovery != nil && r.Discovery.ValidFor(*q.Discovery) && r.Status == nil
	}
	return r.Discovery == nil && (r.Status == nil || r.Status.ValidFor(*q.Command))
}
