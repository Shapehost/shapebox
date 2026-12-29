package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

const checkpointPrefix = "/v1/linux-runtime/checkpoint/"

type RuntimeCheckpointDiscoveryRequest struct {
	Command hostruntime.CheckpointDiscovery `json:"command"`
	Grant   executiongrant.Grant            `json:"grant"`
}
type RuntimeCheckpointSuspendRequest struct {
	Command hostruntime.SuspendCommand `json:"command"`
	Grant   executiongrant.Grant       `json:"grant"`
}
type RuntimeCheckpointResumeRequest struct {
	Command machines.Command     `json:"command"`
	Grant   executiongrant.Grant `json:"grant"`
}
type runtimeCheckpointer interface {
	DiscoverCheckpoint(context.Context, hostruntime.CheckpointDiscovery) (hostruntime.CheckpointDiscoveryResult, error)
	Suspend(context.Context, hostruntime.SuspendCommand) (hostruntime.SuspendResult, error)
	LookupSuspend(context.Context, hostruntime.SuspendCommand) (hostruntime.SuspendResult, bool, error)
	Resume(context.Context, hostruntime.ResumeCommand) (hostruntime.ResumeResult, error)
	LookupResume(context.Context, hostruntime.ResumeCommand) (hostruntime.ResumeResult, bool, error)
}

type checkpointLookup[T any] struct {
	Version       int    `json:"version"`
	CommandSHA256 string `json:"command_sha256"`
	Found         bool   `json:"found"`
	Result        *T     `json:"result,omitempty"`
}

func (h *runtimeHandler) checkpointAuthority(ctx context.Context, g executiongrant.Grant, scope, hash, operation string, source checkpoint.Source, shape runtimeprofile.Shape) error {
	return h.checkpointAuthorityAt(ctx, g, scope, hash, operation, source, shape, time.Now().UTC())
}

// checkpointAuthorityAt is checkpointAuthority with the grant verified at at,
// so a durable receipt can be bound at its own completion time (CKP-18). The
// generation qualification is always observed now.
func (h *runtimeHandler) checkpointAuthorityAt(ctx context.Context, g executiongrant.Grant, scope, hash, operation string, source checkpoint.Source, shape runtimeprofile.Shape, at time.Time) error {
	verify := func() error {
		return executiongrant.VerifyCheckpointFor(h.trust.verifierFor(g), g, scope, hash, source.NodeID, source.NodeGenerationSHA256, operation, at)
	}
	if source.NodeID != h.trust.NodeID || verify() != nil || h.generation == nil {
		return executiongrant.ErrInvalid
	}
	observed, err := h.generation(ctx)
	if err != nil || !observed.Valid() || observed.SHA256 != source.NodeGenerationSHA256 || observed.Generation.Artifacts == nil || shape != observed.Generation.EffectiveRuntimeProfile() {
		return hostruntime.ErrProfileConflict
	}
	a := observed.Generation.Artifacts
	if a.Firecracker != source.FirecrackerSHA256 || a.Jailer != source.JailerSHA256 || a.Kernel != source.KernelSHA256 || a.RootFS != source.RootFSSHA256 || a.DataDisk != source.DataDiskSHA256 || a.Initrd != source.InitrdSHA256 {
		return hostruntime.ErrProfileConflict
	}
	return verify()
}

func (h *runtimeHandler) serveCheckpoint(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == checkpointPrefix+"transition-resume" || r.URL.Path == checkpointPrefix+"transition-resume-prepare" || r.URL.Path == checkpointPrefix+"transition-resume-lookup" {
		h.serveTransitionResume(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"transition-ownership-observation" {
		h.serveTransitionOwnershipObservation(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"transition-collect" || r.URL.Path == checkpointPrefix+"transition-collect-lookup" {
		h.serveTransitionCollect(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"transition-cleanup" || r.URL.Path == checkpointPrefix+"transition-cleanup-lookup" {
		h.serveTransitionCleanup(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"transition-ambiguous" || r.URL.Path == checkpointPrefix+"transition-ambiguous-prepare" || r.URL.Path == checkpointPrefix+"transition-ambiguous-lookup" {
		h.serveTransitionAmbiguous(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"transition-terminal" || r.URL.Path == checkpointPrefix+"transition-terminal-prepare" || r.URL.Path == checkpointPrefix+"transition-terminal-lookup" {
		h.serveTransitionTerminal(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"transition-disposal" || r.URL.Path == checkpointPrefix+"transition-disposal-prepare" || r.URL.Path == checkpointPrefix+"transition-disposal-lookup" {
		h.serveTransitionDisposal(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"transition-ambiguous-disposal" || r.URL.Path == checkpointPrefix+"transition-ambiguous-disposal-prepare" || r.URL.Path == checkpointPrefix+"transition-ambiguous-disposal-lookup" {
		h.serveTransitionAmbiguousDisposal(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"transition-predecessor-disposal" || r.URL.Path == checkpointPrefix+"transition-predecessor-disposal-prepare" || r.URL.Path == checkpointPrefix+"transition-predecessor-disposal-lookup" {
		h.serveTransitionPredecessorDisposal(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"resume-disposal" || r.URL.Path == checkpointPrefix+"resume-disposal-prepare" || r.URL.Path == checkpointPrefix+"resume-disposal-lookup" {
		h.serveCheckpointResumeDisposal(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"ordinary-resume-recovery-repair" || r.URL.Path == checkpointPrefix+"ordinary-resume-recovery-repair-prepare" || r.URL.Path == checkpointPrefix+"ordinary-resume-recovery-repair-lookup" {
		h.serveOrdinaryResumeRecoveryRepair(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"ordinary-resume-cleanup-progress" || r.URL.Path == checkpointPrefix+"ordinary-resume-cleanup" || r.URL.Path == checkpointPrefix+"ordinary-resume-cleanup-prepare" || r.URL.Path == checkpointPrefix+"ordinary-resume-cleanup-lookup" {
		h.serveOrdinaryResumeCleanup(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"ordinary-resume-disposal-progress" || r.URL.Path == checkpointPrefix+"ordinary-resume-disposal" || r.URL.Path == checkpointPrefix+"ordinary-resume-disposal-prepare" || r.URL.Path == checkpointPrefix+"ordinary-resume-disposal-lookup" {
		h.serveOrdinaryResumeDisposal(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"ordinary-resume-recovery" || r.URL.Path == checkpointPrefix+"ordinary-resume-recovery-prepare" || r.URL.Path == checkpointPrefix+"ordinary-resume-recovery-lookup" {
		h.serveOrdinaryResumeRecovery(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"resume-retirement" || r.URL.Path == checkpointPrefix+"resume-retirement-prepare" || r.URL.Path == checkpointPrefix+"resume-retirement-lookup" || r.URL.Path == checkpointPrefix+"resume-retirement-refusal-lookup" {
		h.serveCheckpointResumeRetirement(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"collect" || r.URL.Path == checkpointPrefix+"collect-lookup" {
		h.serveCheckpointCollect(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"cold-contained-recovery" || r.URL.Path == checkpointPrefix+"cold-contained-recovery-lookup" {
		h.serveCheckpointColdContainedRecovery(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"cold-launch-recovery" || r.URL.Path == checkpointPrefix+"cold-launch-recovery-lookup" {
		h.serveCheckpointColdLaunchRecovery(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"cold-disposal" || r.URL.Path == checkpointPrefix+"cold-disposal-lookup" {
		h.serveCheckpointColdDisposal(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"cold" || r.URL.Path == checkpointPrefix+"cold-lookup" {
		h.serveCheckpointCold(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"refusal-probe" || r.URL.Path == checkpointPrefix+"abort" || r.URL.Path == checkpointPrefix+"abort-lookup" {
		h.serveCheckpointPrelaunch(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"recovery-probe" {
		h.serveCheckpointRecovery(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"suspend-recovery-probe" {
		h.serveSuspendRecoveryProbe(w, r)
		return
	}
	if r.URL.Path == damagePath {
		h.serveDamageRecovery(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"damage-startup-lookup" {
		h.serveDamageStartup(w, r, false)
		return
	}
	if r.URL.Path == checkpointPrefix+"damage-startup-manage" {
		h.serveDamageStartup(w, r, true)
		return
	}
	if r.URL.Path == checkpointPrefix+"damage-stop" {
		h.serveDamageStop(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"damage-probe" {
		h.serveCheckpointDamageProbe(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"damage-fence" || r.URL.Path == checkpointPrefix+"damage-fence-lookup" {
		h.serveCheckpointDamageFence(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"suspend-abort" || r.URL.Path == checkpointPrefix+"suspend-abort-lookup" {
		h.serveSuspendAbort(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"suspend-residue-dispose" || r.URL.Path == checkpointPrefix+"suspend-residue-dispose-lookup" {
		h.serveSuspendResidueDisposal(w, r)
		return
	}
	if r.URL.Path == checkpointPrefix+"cleanup" || r.URL.Path == checkpointPrefix+"cleanup-lookup" {
		h.serveCheckpointCleanup(w, r)
		return
	}
	manager, ok := h.manager.(runtimeCheckpointer)
	if !ok {
		http.Error(w, "checkpoint runtime disabled", 404)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid checkpoint request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	decode := func(v any) bool { return decoder.Decode(v) == nil && decoder.Decode(&struct{}{}) == io.EOF }
	write := func(v any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(v) }
	denied := func() { http.Error(w, "checkpoint authority or generation unavailable", 403) }
	unavailable := func() { http.Error(w, "checkpoint unavailable; inspect owned journal", 409) }
	switch strings.TrimPrefix(r.URL.Path, checkpointPrefix) {
	case "discover":
		var in RuntimeCheckpointDiscoveryRequest
		if !decode(&in) || !in.Command.Valid() {
			http.Error(w, "invalid checkpoint discovery", 400)
			return
		}
		c := in.Command
		now := time.Now().UTC()
		if !now.Before(c.ExpiresAt) || c.IssuedAt.After(now.Add(5*time.Second)) || in.Grant.Payload.ExpiresAt.After(c.ExpiresAt) || h.checkpointAuthority(r.Context(), in.Grant, executiongrant.CheckpointDiscoveryScope, c.SHA256(), c.Source.SuspendOperationID, c.Source, c.Resources) != nil {
			denied()
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
		defer cancel()
		result, err := manager.DiscoverCheckpoint(ctx, c)
		if err != nil || !result.ValidFor(c) {
			unavailable()
			return
		}
		write(result)
	case "suspend":
		var in RuntimeCheckpointSuspendRequest
		if !decode(&in) || !in.Command.Valid() {
			http.Error(w, "invalid checkpoint suspend", 400)
			return
		}
		c := in.Command
		if h.checkpointAuthority(r.Context(), in.Grant, executiongrant.CheckpointSuspendScope, c.SHA256(), c.Source.SuspendOperationID, c.Source, c.Resources) != nil {
			denied()
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
		defer cancel()
		var timing hostruntime.SuspendTiming
		ctx = hostruntime.WithSuspendTimingObserver(ctx, func(t hostruntime.SuspendTiming) { timing = t })
		result, err := manager.Suspend(ctx, c)
		if err != nil || !result.ValidFor(c) {
			// CKP-105 follow-up S1: the typed cause (its stage, or the
			// intent_retained refusal) also rides on the 409 as the optional
			// cause header, so the node can report it and stop retrying a
			// suspend that cannot succeed. Status and body are unchanged.
			cause := hostruntime.CheckpointSuspendFailureCause(err)
			logCheckpointSuspendFailure(c, cause)
			logCheckpointSuspendTiming(c, timing, false)
			setFailureCause(w, cause)
			unavailable()
			return
		}
		logCheckpointSuspendTiming(c, timing, true)
		write(result)
	case "resume":
		var in RuntimeCheckpointResumeRequest
		if !decode(&in) || !in.Command.Valid() || in.Command.Version != 5 || in.Command.CheckpointResume == nil {
			http.Error(w, "invalid checkpoint resume", 400)
			return
		}
		c := *in.Command.CheckpointResume
		if c.MachineCommandSHA256 == "" || h.checkpointAuthority(r.Context(), in.Grant, executiongrant.CheckpointResumeScope, c.SHA256(), c.Identity.OperationID, c.Manifest.Source, c.Manifest.Resources) != nil {
			denied()
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
		defer cancel()
		result, err := manager.Resume(ctx, c)
		if err != nil || !result.ValidFor(c) {
			cause := hostruntime.CheckpointResumeFailureCause(err)
			logCheckpointResumeFailure(c, cause)
			setFailureCause(w, cause)
			unavailable()
			return
		}
		write(result)
	case "suspend-lookup":
		var c hostruntime.SuspendCommand
		if !decode(&c) || !c.Valid() {
			http.Error(w, "invalid checkpoint lookup", 400)
			return
		}
		if c.Source.NodeID != h.trust.NodeID {
			denied()
			return
		}
		result, found, err := manager.LookupSuspend(r.Context(), c)
		if err != nil || (found && !result.ValidFor(c)) {
			unavailable()
			return
		}
		out := checkpointLookup[hostruntime.SuspendResult]{Version: 1, CommandSHA256: c.SHA256(), Found: found}
		if found {
			out.Result = &result
		}
		write(out)
	case "resume-lookup":
		var outer machines.Command
		if !decode(&outer) || !outer.Valid() || outer.Version != 5 || outer.CheckpointResume == nil {
			http.Error(w, "invalid checkpoint lookup", 400)
			return
		}
		c := *outer.CheckpointResume
		if c.Manifest.Source.NodeID != h.trust.NodeID {
			denied()
			return
		}
		result, found, err := manager.LookupResume(r.Context(), c)
		if err != nil || (found && !result.ValidFor(c)) {
			unavailable()
			return
		}
		out := checkpointLookup[hostruntime.ResumeResult]{Version: 1, CommandSHA256: c.SHA256(), Found: found}
		if found {
			out.Result = &result
		}
		write(out)
	default:
		http.NotFound(w, r)
	}
}

func checkpointRequest(ctx context.Context, socket, action string, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return helperRequest(ctx, socket, 0, 95*time.Second, "POST", checkpointPrefix+action, bytes.NewReader(raw), out)
}
func RuntimeCheckpointDiscover(ctx context.Context, socket string, in RuntimeCheckpointDiscoveryRequest) (hostruntime.CheckpointDiscoveryResult, error) {
	var out hostruntime.CheckpointDiscoveryResult
	if !in.Command.Valid() {
		return out, errors.New("invalid checkpoint discovery")
	}
	if err := checkpointRequest(ctx, socket, "discover", in, &out); err != nil {
		return out, err
	}
	if !out.ValidFor(in.Command) {
		return hostruntime.CheckpointDiscoveryResult{}, errors.New("invalid checkpoint discovery binding")
	}
	return out, nil
}
func RuntimeCheckpointSuspend(ctx context.Context, socket string, in RuntimeCheckpointSuspendRequest) (hostruntime.SuspendResult, error) {
	var out hostruntime.SuspendResult
	if !in.Command.Valid() {
		return out, errors.New("invalid checkpoint suspend")
	}
	if err := checkpointRequest(ctx, socket, "suspend", in, &out); err != nil {
		return out, err
	}
	if !out.ValidFor(in.Command) {
		return hostruntime.SuspendResult{}, errors.New("invalid checkpoint suspend binding")
	}
	return out, nil
}
func RuntimeCheckpointResume(ctx context.Context, socket string, in RuntimeCheckpointResumeRequest) (hostruntime.ResumeResult, error) {
	var out hostruntime.ResumeResult
	if !in.Command.Valid() || in.Command.Version != 5 || in.Command.CheckpointResume == nil {
		return out, errors.New("invalid checkpoint resume")
	}
	if err := checkpointRequest(ctx, socket, "resume", in, &out); err != nil {
		return out, err
	}
	if !out.ValidFor(*in.Command.CheckpointResume) {
		return hostruntime.ResumeResult{}, errors.New("invalid checkpoint resume binding")
	}
	return out, nil
}
func RuntimeCheckpointSuspendLookup(ctx context.Context, socket string, c hostruntime.SuspendCommand) (hostruntime.SuspendResult, bool, error) {
	var out checkpointLookup[hostruntime.SuspendResult]
	var zero hostruntime.SuspendResult
	if !c.Valid() {
		return zero, false, errors.New("invalid checkpoint lookup")
	}
	if err := checkpointRequest(ctx, socket, "suspend-lookup", c, &out); err != nil {
		return zero, false, err
	}
	if out.Version != 1 || out.CommandSHA256 != c.SHA256() || out.Found != (out.Result != nil) || (out.Result != nil && !out.Result.ValidFor(c)) {
		return zero, false, errors.New("invalid checkpoint lookup binding")
	}
	if !out.Found {
		return zero, false, nil
	}
	return *out.Result, true, nil
}
func RuntimeCheckpointResumeLookup(ctx context.Context, socket string, c machines.Command) (hostruntime.ResumeResult, bool, error) {
	var out checkpointLookup[hostruntime.ResumeResult]
	var zero hostruntime.ResumeResult
	if !c.Valid() || c.Version != 5 || c.CheckpointResume == nil {
		return zero, false, errors.New("invalid checkpoint lookup")
	}
	if err := checkpointRequest(ctx, socket, "resume-lookup", c, &out); err != nil {
		return zero, false, err
	}
	if out.Version != 1 || out.CommandSHA256 != c.CheckpointResume.SHA256() || out.Found != (out.Result != nil) || (out.Result != nil && !out.Result.ValidFor(*c.CheckpointResume)) {
		return zero, false, errors.New("invalid checkpoint lookup binding")
	}
	if !out.Found {
		return zero, false, nil
	}
	return *out.Result, true, nil
}
