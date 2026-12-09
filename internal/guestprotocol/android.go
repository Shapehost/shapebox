package guestprotocol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"regexp"
	"sync"
	"time"
)

const AndroidCapability = "android-readiness-v1"

var androidDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// AndroidProfile is trusted image configuration, never a qualification receipt.
// The first profile deliberately supports only one fixed container and disk set.
// WritableMounts is an optional explicit declaration; when present it must be
// exactly the snapshot-covered template set, so a profile declaring any
// writable mount outside the root/data snapshot disks is never admitted.
type AndroidProfile struct {
	Version        int                            `json:"version"`
	ImageID        string                         `json:"image_id"`
	Container      string                         `json:"container"`
	RootDevice     string                         `json:"root_device"`
	DataDevice     string                         `json:"data_device"`
	WritableMounts []androidruntime.WritableMount `json:"writable_mounts,omitempty"`
}

func (p AndroidProfile) Valid() bool {
	if p.WritableMounts != nil && androidruntime.ValidateWritableMounts(p.WritableMounts) != nil {
		return false
	}
	return p.Version == 1 && len(p.ImageID) == 71 && p.ImageID[:7] == "sha256:" && androidDigest.MatchString(p.ImageID[7:]) && p.Container == "agents-cloud-android" && p.RootDevice == androidruntime.RootDevice && p.DataDevice == androidruntime.DataDevice
}

// SHA256 binds the canonical profile. A valid explicit mount declaration is
// the implicit template set, so it hashes identically to its absence and the
// host's pinned guest-profile binding is unchanged.
func (p AndroidProfile) SHA256() string {
	if p.WritableMounts != nil && androidruntime.ValidateWritableMounts(p.WritableMounts) == nil {
		p.WritableMounts = nil
	}
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type AndroidObserveRequest struct {
	Version       int    `json:"version"`
	GuestBootID   string `json:"guest_boot_id"`
	AgentEpoch    string `json:"agent_epoch"`
	ProfileSHA256 string `json:"profile_sha256"`
	ContainerID   string `json:"container_id"`
}

func (q AndroidObserveRequest) Valid() bool {
	return q.Version == 1 && shutdownBoot.MatchString(q.GuestBootID) && shutdownID.MatchString(q.AgentEpoch) && androidDigest.MatchString(q.ProfileSHA256) && androidDigest.MatchString(q.ContainerID)
}

type AndroidReadiness struct {
	Version int                   `json:"version"`
	Binding AndroidObserveRequest `json:"binding"`
	ImageID string                `json:"image_id"`
	Stage   string                `json:"stage"`
	Ready   bool                  `json:"ready"`
	Width   int                   `json:"width,omitempty"`
	Height  int                   `json:"height,omitempty"`
}

func (r AndroidReadiness) ValidateFor(q AndroidObserveRequest, p AndroidProfile) error {
	if !q.Valid() || !p.Valid() || q.ProfileSHA256 != p.SHA256() || r.Version != 1 || r.Binding != q || r.ImageID != p.ImageID {
		return errors.New("invalid Android observation binding")
	}
	switch r.Stage {
	case "container", "storage", "android", "binder", "adb", "display":
		if r.Ready {
			return errors.New("incomplete Android observation")
		}
	case "ready":
		if !r.Ready || r.Width < 1 || r.Width > 4096 || r.Height < 1 || r.Height > 4096 {
			return errors.New("invalid Android display")
		}
	default:
		return errors.New("invalid Android stage")
	}
	return nil
}

type androidBackend interface {
	Observe(context.Context, AndroidProfile, AndroidObserveRequest) (AndroidReadiness, error)
}
type androidCoordinator struct {
	mu          sync.Mutex
	boot, epoch string
	profile     AndroidProfile
	backend     androidBackend
}

func (a *androidCoordinator) handle(ctx context.Context, q Request, next func(context.Context, Request) Response) Response {
	if q.AndroidAction != nil || q.Op == "android_action" {
		return a.action(ctx, q)
	}
	if q.Android == nil && q.Op != "android_observe" {
		r := next(ctx, q)
		if q.Op == "ready" && r.Error == "" {
			r.Capabilities = append(r.Capabilities, AndroidCapability)
			if _, ok := a.backend.(androidActionBackend); ok {
				r.Capabilities = append(r.Capabilities, androidops.Capability)
			}
			r.AndroidProfileSHA256 = a.profile.SHA256()
			r.AndroidBootID = a.boot
		}
		return r
	}
	r := Response{Version: Version, ID: q.ID}
	if q.Op != "android_observe" || q.Version != Version || q.ID == "" || len(q.ID) > 128 || q.Android == nil || q.Exec != nil || q.Clock != nil || q.File != nil || q.PTY != nil || q.Discover != nil || q.Network != nil || q.NetworkObserve != nil || q.Shutdown != nil || !q.Android.Valid() {
		r.Error = "invalid_android_observe"
		return r
	}
	b := *q.Android
	if b.GuestBootID != a.boot || b.AgentEpoch != a.epoch || b.ProfileSHA256 != a.profile.SHA256() {
		r.Error = "stale_incarnation"
		return r
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	v, e := a.backend.Observe(ctx, a.profile, b)
	if e != nil || v.ValidateFor(b, a.profile) != nil || ctx.Err() != nil {
		r.Error = "android_observation_unconfirmed"
		return r
	}
	r.Android = &v
	return r
}
