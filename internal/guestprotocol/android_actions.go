package guestprotocol

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidorientation"
	"github.com/shapehost/shapebox/internal/androidtext"
)

type androidActionBackend interface {
	Action(context.Context, AndroidProfile, androidops.Request, androidops.Binding, string) (androidops.Result, error)
}

func (a *androidCoordinator) action(ctx context.Context, q Request) Response {
	r := Response{Version: Version, ID: q.ID}
	if q.Version != Version || !shutdownID.MatchString(q.ID) || q.Op != "android_action" || q.AndroidAction == nil || !q.AndroidAction.Valid() || q.Android != nil || q.Exec != nil || q.Clock != nil || q.File != nil || q.PTY != nil || q.Discover != nil || q.Network != nil || q.NetworkObserve != nil || q.Shutdown != nil {
		r.Error = "invalid_android_action"
		return r
	}
	backend, ok := a.backend.(androidActionBackend)
	if !ok {
		r.Error = "unsupported_android_action"
		return r
	}
	expected := androidops.Binding{Version: 2, GuestBootID: a.boot, AgentEpoch: a.epoch, ProfileSHA256: a.profile.SHA256()}
	if b := q.AndroidAction.Binding; b != nil && (b.GuestBootID != expected.GuestBootID || b.AgentEpoch != expected.AgentEpoch || b.ProfileSHA256 != expected.ProfileSHA256) {
		r.Error = "stale_incarnation"
		return r
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	result, err := backend.Action(ctx, a.profile, *q.AndroidAction, expected, q.ID)
	// Only explicit pre-dispatch failures from the pinned incarnation
	// become terminal refusals. Uncertain actions must stay unknown.
	req := q.AndroidAction
	refused := (req.Action == "text" && err == androidtext.ErrNoEditor) ||
		(req.Action == "orientation" && err == androidorientation.ErrStaleEpoch)
	if refused && ctx.Err() == nil && req.Binding != nil && result.Binding == *req.Binding &&
		result.Version == 1 && result.OperationID == q.ID && result.DeviceID == req.DeviceID && result.Action == req.Action {
		r.Exec = &ExecResult{ExitCode: 1}
		return r
	}
	if err != nil || ctx.Err() != nil || !result.ValidFor(*q.AndroidAction, q.ID) {
		r.Error = "android_action_unconfirmed"
		return r
	}
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > MaxOutput {
		r.Error = "android_action_unconfirmed"
		return r
	}
	r.Exec = &ExecResult{Stdout: raw, ExitCode: 0}
	return r
}

var errAPKRefused = errors.New("APK refused")

// sealedAPK is the sealed, immutable upload the guest installs from.
type sealedAPK interface {
	io.ReaderAt
	io.Seeker
}

// installSealedAPK reads the APK's package and native-library ABIs, and calls
// install only when the template can run it. An APK whose native libraries
// include no x86_64 build is returned with Installable false and install is
// never called, so nothing reaches the package manager. A malformed APK or the
// reserved text-input package is an error.
func installSealedAPK(apk sealedAPK, size int64, install func(packageName string) error) (androidops.APK, error) {
	info, e := androidops.InspectAPK(apk, size)
	if e != nil {
		return androidops.APK{}, e
	}
	if !androidops.TenantPackage(info.Package) {
		return androidops.APK{}, errAPKRefused
	}
	if !info.Installable() {
		return info, nil
	}
	if _, e = apk.Seek(0, io.SeekStart); e != nil {
		return androidops.APK{}, e
	}
	if e = install(info.Package); e != nil {
		return androidops.APK{}, e
	}
	return info, nil
}

// installOutcome records what installSealedAPK did: a typed refusal for an APK
// the template cannot run (nothing installed), or the verified installed APK.
func installOutcome(r *androidops.Result, info androidops.APK, contentSHA256 string) {
	r.Package = info.Package
	if !info.Installable() {
		r.Refusal = androidops.RefusalNativeABI
		r.APKNativeABIs = info.NativeABIs
		return
	}
	r.InstalledSHA256 = contentSHA256
}
