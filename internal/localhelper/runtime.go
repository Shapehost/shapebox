package localhelper

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"github.com/shapehost/shapebox/internal/telemetry"
	"io"
	"log"
	"mime"
	"net/http"
	"strings"
	"time"
)

type RuntimeTrust struct {
	NodeID    string `json:"node_id"`
	PublicKey string `json:"public_key"`
	// RetiredPublicKeys are verification-only predecessors of PublicKey, with
	// the same bounds as the CP's execution_retired_public_keys. Staging the
	// next key as PublicKey with the active one retired before the CP rotates
	// lets the CP cut over without restarting the helper mid-operation.
	RetiredPublicKeys []string `json:"retired_public_keys,omitempty"`
}

// MaxRetiredRuntimeKeys matches the CP bound on retired execution keys.
const MaxRetiredRuntimeKeys = 4

// keys lists the current key first, then retired verification-only keys.
func (t RuntimeTrust) keys() []string { return append([]string{t.PublicKey}, t.RetiredPublicKeys...) }

// verifierFor selects the trusted key named by the grant's key_id. A retired
// key verifies only grants it signed itself, and Verify still enforces that
// grant's own issuance window, so a retired key never extends or creates
// authority. An unknown key_id selects the current key, which then refuses the
// grant exactly as a single-key helper would.
func (t RuntimeTrust) verifierFor(g executiongrant.Grant) string {
	for _, key := range t.RetiredPublicKeys {
		if g.Payload.KeyID != "" && g.Payload.KeyID == executiongrant.KeyIDFor(key) {
			return key
		}
	}
	return t.PublicKey
}

func validRuntimeTrustKeys(t RuntimeTrust) error {
	if !canonicalRuntimeKey(t.PublicKey) {
		return errors.New("invalid runtime verification key")
	}
	if len(t.RetiredPublicKeys) > MaxRetiredRuntimeKeys {
		return errors.New("too many retired runtime verification keys")
	}
	seen := map[string]bool{t.PublicKey: true}
	for _, key := range t.RetiredPublicKeys {
		if !canonicalRuntimeKey(key) || seen[key] {
			return errors.New("retired runtime keys must be distinct unpadded base64url Ed25519 public keys")
		}
		seen[key] = true
	}
	return nil
}

func canonicalRuntimeKey(key string) bool {
	raw, e := base64.RawURLEncoding.DecodeString(key)
	return e == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == key
}

type RuntimeStartRequest struct {
	Command machines.Command     `json:"command"`
	Grant   executiongrant.Grant `json:"grant"`
}
type persistentRuntime interface {
	Start(context.Context, string, string) (hostruntime.PersistentStatus, error)
	Inspect(context.Context, string) (hostruntime.PersistentStatus, error)
	Stop(context.Context, string) (hostruntime.PersistentStatus, error)
}
type profiledRuntime interface {
	StartProfile(context.Context, string, string, string, *runtimeprofile.Shape) (hostruntime.PersistentStatus, error)
	RestartProfile(context.Context, hostruntime.RestartSpec, string, *runtimeprofile.Shape) (hostruntime.PersistentStatus, error)
}

type runtimeHandler struct {
	transitionPolicy     hostruntime.PolicyObserver
	transitionContext    func(context.Context) context.Context
	historicalGeneration string
	rebootRecovery       *hostruntime.RebootRecoveryPolicy
	rebootPreparations   *hostruntime.RebootPreparationManager
	manager              persistentRuntime
	trust                RuntimeTrust
	generation           generationOperation
}

func (h *runtimeHandler) historicalGenerationAllowed(generation string) bool {
	return h.historicalGeneration == "" || h.historicalGeneration == generation
}

func loadRuntimeTrust(path string) (RuntimeTrust, error) {
	var t RuntimeTrust
	if e := trustedPath(path, false); e != nil {
		return t, e
	}
	raw, e := protected.ReadSecret(path)
	if e != nil {
		return t, e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&t) != nil || d.Decode(&struct{}{}) != io.EOF || t.NodeID == "" || len(t.NodeID) > 128 || t.PublicKey == "" {
		return t, errors.New("invalid runtime trust")
	}
	if e = validRuntimeTrustKeys(t); e != nil {
		return t, e
	}
	return t, nil
}
func (h *runtimeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.manager == nil {
		http.Error(w, "persistent runtime disabled", 404)
		return
	}
	if r.URL.Path == rebootPreparePath || r.URL.Path == rebootCommitPath {
		h.serveRebootPrepared(w, r)
		return
	}
	if r.URL.Path == rebootRetirementPath {
		h.serveRebootRetirement(w, r)
		return
	}
	if r.URL.Path == rebootCollectionPath {
		h.serveRebootCollection(w, r)
		return
	}
	if r.URL.Path == transitionEvidencePath {
		h.serveTransitionEvidence(w, r)
		return
	}
	if r.URL.Path == qualificationProvenancePath {
		h.serveQualificationProvenance(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, checkpointPrefix) {
		h.serveCheckpoint(w, r)
		return
	}
	if r.URL.Path == fileStreamWarmPath {
		h.serveFileStreamWarm(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, fileStreamPrefix) {
		h.serveFileStream(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, previewPrefix) {
		h.servePreview(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, desktopPrefix) {
		h.serveDesktop(w, r)
		return
	}
	if r.URL.Path == "/v1/linux-runtime/pty" {
		h.servePTY(w, r)
		return
	}
	if r.URL.Path == "/v1/linux-runtime/pty-discovery" {
		h.servePTYDiscovery(w, r)
		return
	}
	if r.URL.Path == "/v1/linux-runtime/file" {
		h.serveFile(w, r)
		return
	}
	if r.URL.Path == "/v1/linux-runtime/exec-retirement" {
		h.serveExecRetirement(w, r)
		return
	}
	if r.URL.Path == "/v1/linux-runtime/exec" {
		h.serveExec(w, r)
		return
	}
	if r.URL.Path == "/v1/linux-runtime/exec-job" {
		h.serveExecJob(w, r)
		return
	}
	if r.URL.Path == "/v1/linux-runtime/authorized-stop" {
		h.serveAuthorizedStop(w, r)
		return
	}
	if r.URL.Path == "/v1/linux-runtime/retained-stopped" || r.URL.Path == "/v1/linux-runtime/retained-delete" {
		h.serveRetainedPeer(w, r)
		return
	}
	if r.URL.Path == "/v1/linux-runtime/delete" {
		h.serveDelete(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, publicationRestorePrefix) {
		h.servePublicationRestore(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, snapshotExportPrefix) {
		h.serveSnapshotExport(w, r)
		return
	}
	if r.URL.Path == "/v1/linux-runtime/snapshot" {
		h.serveSnapshot(w, r)
		return
	}
	if r.URL.Path == "/v1/linux-runtime/snapshot-lookup" {
		h.serveSnapshotLookup(w, r)
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || e != nil || media != "application/json" {
		http.Error(w, "invalid runtime request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var status hostruntime.PersistentStatus
	switch r.URL.Path {
	case "/v1/linux-runtime/start":
		var in RuntimeStartRequest
		if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || !in.Command.Valid() {
			http.Error(w, "invalid runtime command", 400)
			return
		}
		c := in.Command
		if c.Version == 5 {
			http.Error(w, "checkpoint resume requires its dedicated authority", 403)
			return
		}
		s := c.Template
		if c.NodeID != h.trust.NodeID || !s.QualifiedRuntimeProfile() {
			http.Error(w, "unsupported runtime identity or resource profile", 403)
			return
		}
		if executiongrant.VerifyFor(h.trust.verifierFor(in.Grant), in.Grant, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC()) != nil {
			http.Error(w, "invalid start grant", 403)
			return
		}
		if h.generation == nil {
			http.Error(w, "runtime generation unavailable", 409)
			return
		}
		// Generation checks and launch share the earlier of caller and grant deadlines.
		startCtx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
		defer cancel()
		if startCtx.Err() != nil {
			http.Error(w, "runtime start canceled", http.StatusConflict)
			return
		}
		g, err := h.generation(startCtx)
		var artifacts hostruntime.RuntimeArtifacts
		if err != nil || !g.Valid() || g.SHA256 != c.NodeGeneration || json.Unmarshal(c.Artifacts, &artifacts) != nil || g.Generation.Artifacts == nil || artifacts != *g.Generation.Artifacts {
			http.Error(w, "runtime generation changed", 409)
			return
		}
		if (g.Generation.RuntimeProfile != nil && s.RuntimeProfile == nil) || s.EffectiveRuntimeProfile() != g.Generation.EffectiveRuntimeProfile() {
			http.Error(w, "runtime base profile changed", 409)
			return
		}
		// Recheck expiry after potentially expensive local artifact/preflight verification.
		if executiongrant.VerifyFor(h.trust.verifierFor(in.Grant), in.Grant, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now().UTC()) != nil {
			http.Error(w, "start grant expired", 403)
			return
		}
		if startCtx.Err() != nil {
			http.Error(w, "runtime start canceled", http.StatusConflict)
			return
		}
		if c.Version == 4 {
			manager, ok := h.manager.(runtimePublicationImporter)
			spec, err := c.PublicationRestoreSpec()
			if !ok || err != nil {
				http.Error(w, "qualified publication restore unavailable", 409)
				return
			}
			status, e = manager.StartPublicationRestore(startCtx, spec)
		} else if c.Version == 3 {
			manager, ok := h.manager.(interface {
				RestoreSnapshot(context.Context, hostruntime.SnapshotRestoreSpec) (hostruntime.PersistentStatus, error)
			})
			if !ok || c.RestoreIdentity == nil || c.RestoreIdentity.Validate() != nil || c.RestoreIdentity.MachineID != c.MachineID || c.RestoreIdentity.OperationID != c.OperationID || c.RestoreIdentity.SnapshotID != c.SnapshotID {
				http.Error(w, "qualified snapshot restore unavailable", 409)
				return
			}
			status, e = manager.RestoreSnapshot(startCtx, hostruntime.SnapshotRestoreSpec{SnapshotID: c.SnapshotID, ManifestSHA256: c.SnapshotManifestSHA256, ProjectID: c.RestoreProjectID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), NetworkMode: c.Template.EffectiveNetworkMode(), RuntimeProfile: c.Template.RuntimeProfile, Identity: *c.RestoreIdentity})
		} else if fleet, ok := h.manager.(profiledRuntime); ok {
			if c.Version == 2 {
				shape := c.Template.RuntimeProfile
				if c.ColdOrigin != nil {
					effective := c.Template.EffectiveRuntimeProfile()
					shape = &effective
				}
				status, e = fleet.RestartProfile(startCtx, hostruntime.RestartSpec{OperationID: c.OperationID, CommandSHA256: c.SHA256(), PreviousOperationID: c.PreviousOperationID, PreviousCommandSHA256: c.PreviousCommandSHA256, DiskOwnerOperationID: c.DiskOwnerOperationID, Generation: c.Generation, ColdOrigin: c.ColdOrigin}, c.Template.EffectiveNetworkMode(), shape)
			} else {
				status, e = fleet.StartProfile(startCtx, c.OperationID, c.SHA256(), c.Template.EffectiveNetworkMode(), c.Template.RuntimeProfile)
			}
		} else if c.Template.RuntimeProfile != nil {
			http.Error(w, "explicit runtime profiles require configured fleet capacity", 409)
			return
		} else if c.Template.EffectiveNetworkMode() != "isolated_no_nic" {
			http.Error(w, "networked runtime capacity not configured", 409)
			return
		} else if c.Version == 2 {
			manager, ok := h.manager.(interface {
				Restart(context.Context, hostruntime.RestartSpec) (hostruntime.PersistentStatus, error)
			})
			if !ok {
				http.Error(w, "cold restart unavailable", 409)
				return
			}
			status, e = manager.Restart(startCtx, hostruntime.RestartSpec{OperationID: c.OperationID, CommandSHA256: c.SHA256(), PreviousOperationID: c.PreviousOperationID, PreviousCommandSHA256: c.PreviousCommandSHA256, DiskOwnerOperationID: c.DiskOwnerOperationID, Generation: c.Generation, ColdOrigin: c.ColdOrigin})
		} else {
			status, e = h.manager.Start(startCtx, c.OperationID, c.SHA256())
		}
	case "/v1/linux-runtime/inspect", "/v1/linux-runtime/stop", "/v1/linux-runtime/lookup":
		var in struct {
			OperationID string `json:"operation_id"`
		}
		if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || !operationIDValid(in.OperationID) {
			http.Error(w, "invalid runtime operation", 400)
			return
		}
		if r.URL.Path == "/v1/linux-runtime/lookup" {
			status, e = h.manager.Inspect(r.Context(), in.OperationID)
			result := RuntimeLookupResponse{Version: 1, Scope: "persistent_runtime_lookup", OperationID: in.OperationID, Found: e == nil}
			// A suspended checkpoint has no live runtime and no stopped receipt,
			// so Inspect reports recovery required. Answer it as a typed state
			// only when the exact current suspended capture names this
			// operation; every other recovery-required answer stays 409.
			if errors.Is(e, hostruntime.ErrRecoveryRequired) {
				if lookup, ok := h.manager.(suspendedRuntimeLookup); ok {
					if suspended, err := lookup.LookupSuspended(r.Context(), in.OperationID); err == nil && suspended.Valid() && suspended.OperationID == in.OperationID {
						result.Suspended = &suspended
						w.Header().Set("Content-Type", "application/json")
						json.NewEncoder(w).Encode(result)
						return
					}
				}
				// CKP-105 follow-up S1: the source of a suspend whose intent
				// is retained without a receipt gets a typed answer instead of
				// the bare 409. It is still not a live or terminal status.
				if lookup, ok := h.manager.(suspendUnsettledRuntimeLookup); ok {
					if unsettled, err := lookup.LookupSuspendUnsettled(r.Context(), in.OperationID); err == nil && unsettled.Valid() && unsettled.OperationID == in.OperationID {
						result.SuspendUnsettled = &unsettled
						w.Header().Set("Content-Type", "application/json")
						json.NewEncoder(w).Encode(result)
						return
					}
				}
			}
			if e != nil && !errors.Is(e, hostruntime.ErrNotFound) {
				setVMMExit(w, e)
				http.Error(w, "runtime ownership uncertain", 409)
				return
			}
			if e == nil {
				result.Status = &status
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(result)
			return
		}
		if r.URL.Path == "/v1/linux-runtime/inspect" {
			status, e = h.manager.Inspect(r.Context(), in.OperationID)
		} else {
			status, e = h.manager.Stop(r.Context(), in.OperationID)
		}
	default:
		http.Error(w, "unknown runtime operation", 404)
		return
	}
	if e != nil {
		log.Printf("local runtime %s failed%s: %v", r.URL.Path, telemetry.LogSuffix(r.Context()), e)
		setVMMExit(w, e)
		http.Error(w, "runtime unavailable; inspect owned journal", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}
func RuntimeStart(ctx context.Context, socket string, request RuntimeStartRequest) (hostruntime.PersistentStatus, error) {
	var result hostruntime.PersistentStatus
	b, e := json.Marshal(request)
	if e != nil {
		return result, e
	}
	e = helperRequest(ctx, socket, 0, 125*time.Second, "POST", "/v1/linux-runtime/start", bytes.NewReader(b), &result)
	if e == nil && (result.OperationID != request.Command.OperationID || result.CommandSHA256 != request.Command.SHA256()) {
		return hostruntime.PersistentStatus{}, errors.New("runtime result binding mismatch")
	}
	return result, e
}
func runtimeOperation(ctx context.Context, socket, id, action string) (hostruntime.PersistentStatus, error) {
	var result hostruntime.PersistentStatus
	if !operationIDValid(id) {
		return result, errors.New("invalid runtime operation")
	}
	b, _ := json.Marshal(map[string]string{"operation_id": id})
	e := helperRequest(ctx, socket, 0, 35*time.Second, "POST", "/v1/linux-runtime/"+action, bytes.NewReader(b), &result)
	if e == nil && result.OperationID != id {
		return hostruntime.PersistentStatus{}, errors.New("runtime result binding mismatch")
	}
	return result, e
}
func RuntimeInspect(ctx context.Context, socket, id string) (hostruntime.PersistentStatus, error) {
	return runtimeOperation(ctx, socket, id, "inspect")
}
func RuntimeStop(ctx context.Context, socket, id string) (hostruntime.PersistentStatus, error) {
	return runtimeOperation(ctx, socket, id, "stop")
}

type RuntimeLookupResponse struct {
	Version     int                           `json:"version"`
	Scope       string                        `json:"scope"`
	OperationID string                        `json:"operation_id"`
	Found       bool                          `json:"found"`
	Status      *hostruntime.PersistentStatus `json:"status,omitempty"`
	// Suspended is set, with Found false, when the operation exited into the
	// workspace's current suspended checkpoint.
	Suspended *hostruntime.SuspendedRuntime `json:"suspended,omitempty"`
	// SuspendUnsettled is set, with Found false, when the operation is the
	// source of a suspend whose intent is retained without a receipt
	// (CKP-105 follow-up S1). Optional: an ordinary answer is byte-identical.
	SuspendUnsettled *hostruntime.SuspendUnsettledRuntime `json:"suspend_unsettled,omitempty"`
}
type suspendedRuntimeLookup interface {
	LookupSuspended(context.Context, string) (hostruntime.SuspendedRuntime, error)
}
type suspendUnsettledRuntimeLookup interface {
	LookupSuspendUnsettled(context.Context, string) (hostruntime.SuspendUnsettledRuntime, error)
}

// RuntimeLookup returns the live or terminal status, nil when absent, or a
// *hostruntime.SuspendedRuntimeError (errors.Is ErrRuntimeSuspended) when the
// operation is the source of the current suspended checkpoint. The suspended
// answer is an error so that callers which treat nil as absent, such as start,
// never read it as permission to launch.

func RuntimeLookup(ctx context.Context, socket, id string) (*hostruntime.PersistentStatus, error) {
	if !operationIDValid(id) {
		return nil, errors.New("invalid runtime operation")
	}
	raw, _ := json.Marshal(map[string]string{"operation_id": id})
	var result RuntimeLookupResponse
	if e := helperRequest(ctx, socket, 0, 35*time.Second, "POST", "/v1/linux-runtime/lookup", bytes.NewReader(raw), &result); e != nil {
		return nil, e
	}
	return runtimeLookupResult(result, id)
}
func runtimeLookupResult(result RuntimeLookupResponse, id string) (*hostruntime.PersistentStatus, error) {
	if result.Version != 1 || result.Scope != "persistent_runtime_lookup" || result.OperationID != id || result.Found != (result.Status != nil) {
		return nil, errors.New("invalid runtime lookup response")
	}
	if result.Suspended != nil && result.SuspendUnsettled != nil {
		return nil, errors.New("invalid runtime lookup response")
	}
	if result.Suspended != nil {
		if result.Found || !result.Suspended.Valid() || result.Suspended.OperationID != id {
			return nil, errors.New("invalid runtime lookup response")
		}
		return nil, &hostruntime.SuspendedRuntimeError{Runtime: *result.Suspended}
	}
	if result.SuspendUnsettled != nil {
		if result.Found || !result.SuspendUnsettled.Valid() || result.SuspendUnsettled.OperationID != id {
			return nil, errors.New("invalid runtime lookup response")
		}
		return nil, &hostruntime.SuspendUnsettledRuntimeError{Runtime: *result.SuspendUnsettled}
	}
	if result.Status != nil && (result.Status.OperationID != id || !result.Status.ValidObservation()) {
		return nil, errors.New("invalid runtime lookup evidence")
	}
	return result.Status, nil
}
