// Package guestdesktop defines the fixed desktop policy. Guest leases are
// cleanup bounds, not a substitute for host-verified signed authority.
package guestdesktop

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

const (
	Version          = 1
	PolicyID         = "rfb3.8-raw-v1"
	PixelFormat      = "rgb888-le32"
	Width            = 1280
	Height           = 800
	MaxEnvelopeBytes = 16 << 10
	MaxChunkBytes    = 32 << 10
	MaxLease         = 30 * time.Second
	MaxSession       = 30 * time.Minute
	VSockPort        = 1025
)

var ErrInvalid = errors.New("invalid guest desktop contract")
var id = regexp.MustCompile(`^[0-9a-f]{32}$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var boot = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var node = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

type Mode string

const (
	ModeView    Mode = "view"
	ModeControl Mode = "control"
)

type Runtime struct {
	ProjectID            string `json:"project_id"`
	MachineID            string `json:"machine_id"`
	AssignmentID         string `json:"assignment_id"`
	StartOperationID     string `json:"start_operation_id"`
	StartCommandSHA256   string `json:"start_command_sha256"`
	NodeID               string `json:"node_id"`
	NodeGenerationSHA256 string `json:"node_generation_sha256"`
	MachineGeneration    int64  `json:"machine_generation"`
	AssignmentEpoch      int64  `json:"assignment_epoch"`
}

func (r Runtime) Validate() error {
	for _, v := range []string{r.ProjectID, r.MachineID, r.AssignmentID, r.StartOperationID} {
		if !id.MatchString(v) {
			return ErrInvalid
		}
	}
	if !digest.MatchString(r.StartCommandSHA256) || !digest.MatchString(r.NodeGenerationSHA256) || !node.MatchString(r.NodeID) || r.MachineGeneration < 1 || r.AssignmentEpoch < 1 {
		return ErrInvalid
	}
	return nil
}

type Policy struct {
	PolicyID    string `json:"policy_id"`
	Width       uint16 `json:"width"`
	Height      uint16 `json:"height"`
	PixelFormat string `json:"pixel_format"`
}

func FixedPolicy() Policy   { return Policy{PolicyID, Width, Height, PixelFormat} }
func AndroidPolicy() Policy { return Policy{"android-rfb3.8-raw-v1", 720, 1280, PixelFormat} }
func AndroidLandscapePolicy() Policy {
	return Policy{"android-rfb3.8-raw-landscape-v1", 1280, 720, PixelFormat}
}
func (p Policy) IsAndroid() bool { return p == AndroidPolicy() || p == AndroidLandscapePolicy() }
func (p Policy) Validate() error {
	if p != FixedPolicy() && !p.IsAndroid() {
		return ErrInvalid
	}
	return nil
}

type Discovery struct {
	Version int `json:"version"`
	Runtime
	Policy
	SessionID   string `json:"session_id"`
	ChallengeID string `json:"challenge_id"`
	Mode        Mode   `json:"mode"`
}

func (d Discovery) Validate() error {
	if d.Version != Version || d.Runtime.Validate() != nil || d.Policy.Validate() != nil || !id.MatchString(d.SessionID) || !id.MatchString(d.ChallengeID) || (d.Mode != ModeView && d.Mode != ModeControl) {
		return ErrInvalid
	}
	return nil
}
func (d Discovery) SHA256() (string, error) { return hash(d, d.Validate()) }

type Epochs struct {
	GuestBootID  string `json:"guest_boot_id"`
	AgentEpoch   string `json:"agent_epoch"`
	DesktopEpoch string `json:"desktop_epoch"`
}

func (e Epochs) Validate() error {
	if !boot.MatchString(e.GuestBootID) || !id.MatchString(e.AgentEpoch) || !id.MatchString(e.DesktopEpoch) {
		return ErrInvalid
	}
	return nil
}

type DiscoveryResult struct {
	Version       int       `json:"version"`
	Discovery     Discovery `json:"discovery"`
	RequestSHA256 string    `json:"request_sha256"`
	Epochs
}

func (r DiscoveryResult) ValidFor(d Discovery) bool {
	h, e := d.SHA256()
	return e == nil && r.Version == Version && r.Discovery == d && r.RequestSHA256 == h && r.Epochs.Validate() == nil
}

type Identity struct {
	Runtime
	Policy
	Epochs
	SessionID    string `json:"session_id"`
	AttachmentID string `json:"attachment_id"`
	Mode         Mode   `json:"mode"`
}

func (i Identity) Validate() error {
	if i.Runtime.Validate() != nil || i.Policy.Validate() != nil || i.Epochs.Validate() != nil || !id.MatchString(i.SessionID) || !id.MatchString(i.AttachmentID) || (i.Mode != ModeView && i.Mode != ModeControl) {
		return ErrInvalid
	}
	return nil
}

type Request struct {
	Version   int       `json:"version"`
	Action    string    `json:"action"`
	Identity  Identity  `json:"identity"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (r Request) Validate() error {
	if r.Version != Version || (r.Action != "open" && r.Action != "renew" && r.Action != "close") || r.Identity.Validate() != nil || r.ExpiresAt.IsZero() || r.ExpiresAt.Location() != time.UTC {
		return ErrInvalid
	}
	return nil
}
func (r Request) ValidAt(now time.Time) bool {
	return r.Validate() == nil && r.ExpiresAt.After(now) && !r.ExpiresAt.After(now.Add(MaxLease))
}
func (r Request) SHA256() (string, error) { return hash(r, r.Validate()) }
func hash(v any, e error) (string, error) {
	if e != nil {
		return "", e
	}
	b, e := json.Marshal(v)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Open and Renew are distinct authority inputs; their hashes include the action
// discriminator even though callers need not supply an action string.
type Open struct {
	Version   int       `json:"version"`
	Identity  Identity  `json:"identity"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (o Open) Request() Request        { return Request{o.Version, "open", o.Identity, o.ExpiresAt} }
func (o Open) Validate() error         { return o.Request().Validate() }
func (o Open) SHA256() (string, error) { return o.Request().SHA256() }

type Renew struct {
	Version   int       `json:"version"`
	Identity  Identity  `json:"identity"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (r Renew) Request() Request        { return Request{r.Version, "renew", r.Identity, r.ExpiresAt} }
func (r Renew) Validate() error         { return r.Request().Validate() }
func (r Renew) SHA256() (string, error) { return r.Request().SHA256() }
