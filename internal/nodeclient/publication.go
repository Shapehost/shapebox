package nodeclient

import (
	"context"
	"errors"
	"io"
	"regexp"
	goruntime "runtime"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
)

// These adapters keep source authority in the root helper, and credentials in
// the node's operator-configured backend. No command can supply an endpoint.
type PublicationRuntime struct {
	Begin   func(context.Context, string, hostruntime.ExportCommand, executiongrant.Grant) (hostruntime.ExportStatus, error)
	Lookup  func(context.Context, string, hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error)
	Reader  func(context.Context, string, hostruntime.ExportCommand, string, func(context.Context) (executiongrant.Grant, error)) (io.ReaderAt, error)
	Release func(context.Context, string, hostruntime.ExportCommand, hostruntime.ExportDecision, executiongrant.Grant) (hostruntime.ExportStatus, error)
}
type PublicationBackendFactory func(context.Context) (snapshotpublication.Backend, func(), error)
type publicationBackendSettings struct {
	Identity machines.PublicationBackend
	Open     PublicationBackendFactory
	// Role is the credential role the node's backend file names ("" for
	// none). It is reported as evidence and decides only whether this node
	// sweeps stale multipart uploads (SNP-06/SNP-13 S2).
	Role              string
	accessKeyIDSHA256 func() (string, error)
}

var publicationBackendID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func (c *Client) SetPublicationBackend(identity machines.PublicationBackend, open PublicationBackendFactory) error {
	if open == nil || !publicationBackendID.MatchString(identity.ID) || !qualificationHex64.MatchString(identity.ConfigSHA256) || (identity.Scope != "local" && identity.Scope != "independent_unqualified") {
		return errors.New("invalid publication backend binding")
	}
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.publicationBackend.accessKeyIDSHA256 != nil {
		return errors.New("publication reporting backend already bound")
	}
	c.publicationMultipartCursor = snapshotstore.MultipartCursor{}
	c.publicationBackend = publicationBackendSettings{Identity: identity, Open: open, Role: c.publicationBackend.Role}
	return nil
}

// SetPublicationCredentialRole records the credential role the node's own
// backend file names: "" (none, the REV_S3 behaviour), "publisher" or
// "collector". A named role is sent with collection-next as credential_role;
// with none the request is byte-for-byte unchanged, so an older control plane
// that decodes strictly still accepts it. A publisher skips the stale
// multipart sweep, which its narrowed credential cannot do. The control plane
// treats the role as evidence only.
func (c *Client) SetPublicationCredentialRole(role string) error {
	if role != "" && !machines.ValidPublicationCredentialRole(role) {
		return errors.New("invalid publication credential role")
	}
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.publicationBackend.Role != role {
		if c.publicationBackend.accessKeyIDSHA256 != nil {
			return errors.New("publication reporting role already bound")
		}
		c.publicationMultipartCursor = snapshotstore.MultipartCursor{}
	}
	c.publicationBackend.Role = role
	return nil
}

// SetPublicationAccessKeyIDReporter binds an opt-in reader after backend
// and role setup. Subsequent setters cannot silently drop or rebind it.
func (c *Client) SetPublicationAccessKeyIDReporter(read func() (string, error)) error {
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	b := &c.publicationBackend
	if read == nil || b.accessKeyIDSHA256 != nil || !b.Identity.Enabled || b.Open == nil || !machines.ValidPublicationCredentialRole(b.Role) {
		return errors.New("invalid publication credential report binding")
	}
	b.accessKeyIDSHA256 = read
	return nil
}

func (c *Client) SetPublicationRuntime(runtime PublicationRuntime) error {
	if runtime.Begin == nil || runtime.Lookup == nil || runtime.Reader == nil || runtime.Release == nil {
		return errors.New("incomplete publication runtime")
	}
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.publicationRuntime = runtime
	return nil
}
func publicationBackendMatches(b machines.PublicationBackend, c hostruntime.ExportCommand) bool {
	return b.ID == c.BackendID && b.ConfigSHA256 == c.BackendConfigSHA256 && b.Scope == c.BackendScope
}
func (c *Client) publicationPost(ctx context.Context, path string, in, out any) error {
	request, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.execPost(request, "/v1/nodes/publications/"+path, in, out)
}
func (c *Client) publicationGrant(ctx context.Context, command hostruntime.ExportCommand, scope, hash string) (executiongrant.Grant, error) {
	var a machines.PublicationAuthorization
	e := c.publicationPost(ctx, "authorize", map[string]string{"publication_id": command.PublicationID, "command_sha256": command.SHA256(), "scope": scope}, &a)
	if e != nil {
		return executiongrant.Grant{}, e
	}
	p := a.Grant.Payload
	now := time.Now()
	if p.Scope != scope || p.CommandSHA256 != hash || p.NodeID != command.NodeID || p.NodeGenerationSHA256 != command.NodeGenerationSHA256 || p.OperationID != command.OperationID || p.IssuedAt.IsZero() || p.IssuedAt.After(now.Add(time.Second)) || !now.Before(p.ExpiresAt) || p.ExpiresAt.Sub(p.IssuedAt) > executiongrant.MaxLifetime {
		return executiongrant.Grant{}, errors.New("invalid publication authority binding")
	}
	return a.Grant, nil
}
func (c *Client) publicationLookup(ctx context.Context, runtime PublicationRuntime, socket string, command hostruntime.ExportCommand) (hostruntime.ExportStatus, bool, error) {
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return runtime.Lookup(call, socket, command)
}
func (c *Client) flushPublicationSuccess(ctx context.Context, s publicationState, settings publicationBackendSettings, runtime PublicationRuntime, socket string) error {
	if s.Released != nil {
		return nil
	}
	command := s.Command
	if s.Result == nil {
		if runtime.Lookup == nil || socket == "" {
			return errors.New("publication source runtime unavailable")
		}
		if !s.Intent {
			s.Intent = true
			if e := c.savePublication(s); e != nil {
				return e
			}
		}
		// Receipt lookup cannot create a reference or read source bytes. Existing
		// publication bytes may be verified read-only after an ambiguous result.
		status, found, e := c.publicationLookup(ctx, runtime, socket, command)
		if e != nil {
			return errors.New("publication source lookup unavailable; intent retained")
		}
		if found && !status.ValidFor(command) {
			return errors.New("publication source identity mismatch")
		}
		if s.Prepared != nil && (!found || status.State == "preparing") {
			return errors.New("prepared source reference disappeared; identity retained")
		}
		if found && (status.State == "closing" || status.State == "released") {
			// A prior terminal CP acknowledgement may have outlived the node journal.
			// Recover only its exact verified decision; no new source access occurs.
			if status.Decision == nil || status.Decision.Outcome != "verified" {
				return errors.New("publication source terminal state requires reconciliation")
			}
			result := machines.PublicationResult{Command: command, ManifestSHA256: status.Decision.ManifestSHA256}
			s.Result = &result
			if e = c.savePublication(s); e != nil {
				return e
			}
		} else {
			if found && status.State == "prepared" {
				s.Prepared = &status
				if e = c.savePublication(s); e != nil {
					return e
				}
			}
			if c.publicationPublishDeferred(command.PublicationID) {
				return errPublicationPublishDeferred
			}
			if e = c.publishBytes(ctx, &s, settings, runtime, socket); e != nil {
				// A canceled or expired pass (cancellation observed, worker
				// stopping) is not a publication failure and is not deferred.
				if ctx.Err() == nil {
					c.publicationPublishFailed(command.PublicationID)
				}
				return e
			}
			delete(c.publicationPublishFailures, command.PublicationID)
		}
	}
	if s.Completion == nil {
		var reply struct {
			Completion machines.PublicationCompletion `json:"completion"`
			Replayed   bool                           `json:"replayed"`
		}
		if e := c.publicationPost(ctx, "complete", s.Result, &reply); e != nil {
			return e
		}
		if !validPublicationCompletion(reply.Completion, s, false) {
			return errors.New("invalid publication completion")
		}
		s.Completion = &reply.Completion
		if e := c.savePublication(s); e != nil {
			return e
		}
	}
	if s.HelperReleased == nil {
		if runtime.Lookup == nil || runtime.Release == nil || socket == "" {
			return errors.New("publication release runtime unavailable")
		}
		status, found, e := c.publicationLookup(ctx, runtime, socket, command)
		if e != nil {
			return errors.New("publication release lookup unavailable")
		}
		if found && (!status.ValidFor(command) || (status.Decision != nil && status.Decision.SHA256() != s.Completion.Decision.SHA256())) {
			return errors.New("publication release identity mismatch")
		}
		if !found || status.State != "released" {
			grant, e := c.publicationGrant(ctx, command, executiongrant.SnapshotExportReleaseScope, s.Completion.Decision.SHA256())
			if e != nil {
				return e
			}
			call, cancel := context.WithTimeout(ctx, 10*time.Second)
			status, e = runtime.Release(call, socket, command, s.Completion.Decision, grant)
			cancel()
			if e != nil {
				return errors.New("publication release incomplete; holds retained")
			}
		}
		if !status.ValidFor(command) || status.State != "released" || status.Decision == nil || status.Decision.SHA256() != s.Completion.Decision.SHA256() {
			return errors.New("invalid publication release receipt")
		}
		s.HelperReleased = &status
		if e = c.savePublication(s); e != nil {
			return e
		}
	}
	var reply struct {
		Completion machines.PublicationCompletion `json:"completion"`
		Replayed   bool                           `json:"replayed"`
	}
	if e := c.publicationPost(ctx, "released", s.HelperReleased, &reply); e != nil {
		return e
	}
	if !validPublicationCompletion(reply.Completion, s, true) {
		return errors.New("invalid publication release acknowledgement")
	}
	s.Released = &reply.Completion
	return c.savePublication(s)
}
func (c *Client) publishBytes(ctx context.Context, s *publicationState, settings publicationBackendSettings, runtime PublicationRuntime, socket string) error {
	release, gateErr := c.acquirePublicationTransfer(ctx)
	if gateErr != nil {
		return gateErr
	}
	defer release()
	if settings.Open == nil || !publicationBackendMatches(settings.Identity, s.Command) {
		return errors.New("publication backend unavailable or changed; identity retained")
	}
	backend, closeBackend, e := settings.Open(ctx)
	if e != nil {
		return errors.New("publication backend unavailable")
	}
	if closeBackend != nil {
		defer closeBackend()
	}
	engine, e := snapshotpublication.New(backend)
	if e != nil {
		return e
	}
	command := s.Command
	// Verify the same manifest after ambiguity before re-reading source. Metadata
	// alone never establishes completion; pin the lookup before verifying every referenced byte.
	published, e := engine.LookupVersioned(ctx, command.Source, command.PublicationID, command.EffectiveManifestVersion())
	if e == nil {
		if s.Prepared == nil {
			return errors.New("existing publication lacks prepared source reference")
		}
		published, e = engine.VerifyVersionedPinned(ctx, command.Source, command.PublicationID, command.EffectiveManifestVersion(), published.ManifestSHA256)
		if e != nil {
			return errors.New("existing publication failed byte verification; identity retained")
		}
	} else if errors.Is(e, snapshotpublication.ErrNotFound) {
		if !publicationEncoderCompatible(command, goruntime.Version()) {
			return errors.New("publication encoder unavailable; immutable intent and holds retained")
		}
		if !settings.Identity.Enabled {
			return errors.New("publication backend disabled; no new writes")
		}
		if runtime.Begin == nil || runtime.Reader == nil {
			return errors.New("publication source runtime unavailable")
		}
		grant, grantErr := c.publicationGrant(ctx, command, executiongrant.SnapshotExportBeginScope, command.SHA256())
		if grantErr != nil {
			return grantErr
		}
		if s.Prepared == nil {
			call, cancel := context.WithDeadline(ctx, grant.Payload.ExpiresAt)
			status, err := runtime.Begin(call, socket, command, grant)
			cancel()
			if err != nil || !status.ValidFor(command) || status.State != "prepared" {
				return errors.New("publication source preparation incomplete; intent retained")
			}
			s.Prepared = &status
			if e = c.savePublication(*s); e != nil {
				return e
			}
		}

		refresh := func(call context.Context) (executiongrant.Grant, error) {
			return c.publicationGrant(call, command, executiongrant.SnapshotExportReadScope, command.SHA256())
		}
		root, readerErr := runtime.Reader(ctx, socket, command, "root", refresh)
		if readerErr != nil {
			return readerErr
		}
		data, readerErr := runtime.Reader(ctx, socket, command, "data", refresh)
		if readerErr != nil {
			return readerErr
		}
		if command.PublicationFormat == nil {
			value, err := engine.Publish(ctx, command.Source, command.PublicationID, root, data)
			e = err
			published.ManifestSHA256 = value.ManifestSHA256
		} else {
			value, err := engine.PublishV2(ctx, command.Source, command.PublicationID, command.PublicationFormat.EncoderProfile, root, data)
			e = err
			published.ManifestSHA256 = value.ManifestSHA256
		}
		// The engine joins a failed put with its readback error. Keep only the
		// explicit write refusal, never provider details or the joined cause.
		if errors.Is(e, snapshotstore.ErrStorageFull) {
			return snapshotstore.ErrStorageFull
		}
	}
	if e != nil {
		return errors.New("publication bytes not verified; intent and charges retained")
	}
	result := machines.PublicationResult{Command: command, ManifestSHA256: published.ManifestSHA256}
	s.Result = &result
	return c.savePublication(*s)
}
func (c *Client) ReconcilePublications(ctx context.Context) error {
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	c.mu.Lock()
	open, node := c.lock != nil, c.state.NodeID
	enabled := c.cfg.PublicationReconciliation
	settings, runtime, socket := c.publicationBackend, c.publicationRuntime, c.cfg.HelperSocket
	c.mu.Unlock()
	if !open {
		return errors.New("client closed")
	}
	if !enabled {
		return nil
	}
	records, e := c.readPublications(ctx)
	if e != nil {
		return e
	}
	c.prunePublicationPublishFailures(records)
	// Retirement runs first, so a full journal of settled records frees space
	// before a cancellation it could not otherwise record is refused. Its
	// failure never blocks the rest of the poll.
	retired := c.retirePublications(ctx, records)
	if handled, err := c.nextPublicationCancellation(ctx, records, node, runtime, socket); errors.Is(err, errPublicationInboxFull) {
		// The cancellation stays with the control plane, still canceling, which
		// fences collection in its project. The node reports the typed refusal,
		// and the control plane then hands out its other cancellations first.
		// The node's own unfinished records and collection use no new journal
		// record and must not starve behind it.
		var full *publicationInboxFullError
		refusal := error(nil)
		if errors.As(err, &full) {
			refusal = c.refusePublicationCancellation(ctx, full.cancellation, len(records))
		}
		if flushed, flushErr := c.flushNextPublication(ctx, records, node, settings, runtime, socket); flushed {
			return errors.Join(err, refusal, retired, flushErr)
		}
		return errors.Join(err, refusal, retired, c.collectPublication(ctx, node, settings, true))
	} else if err != nil || handled {
		return errors.Join(retired, err)
	}
	if flushed, err := c.flushNextPublication(ctx, records, node, settings, runtime, socket); flushed {
		return errors.Join(retired, err)
	}
	return errors.Join(retired, c.admitPublication(ctx, records, node, settings, runtime, socket))
}

// admitPublication runs when no journaled record has work left: it journals
// and starts at most one new export, or runs collection when there is none.
func (c *Client) admitPublication(ctx context.Context, records map[string]publicationState, node string, settings publicationBackendSettings, runtime PublicationRuntime, socket string) error {
	if len(records) >= publicationInboxLimit {
		// No further export identity can be journaled. Collection and the
		// multipart sweep use no journal record, so they still run.
		return c.collectPublication(ctx, node, settings, true)
	}
	if !settings.Identity.Enabled || settings.Open == nil {
		return nil
	}
	var reply struct {
		Command *hostruntime.ExportCommand `json:"command"`
	}
	if e := c.publicationPost(ctx, "next", struct{}{}, &reply); e != nil {
		return e
	}
	if reply.Command == nil {
		// No pending or newly admitted work, so an idle sweep is allowed.
		return c.collectPublication(ctx, node, settings, true)
	}
	command := *reply.Command
	if !command.Valid() || command.NodeID != node || !publicationBackendMatches(settings.Identity, command) {
		return errors.New("assigned publication binding mismatch")
	}
	if old, ok := records[command.PublicationID]; ok {
		if old.CommandSHA256 != command.SHA256() {
			return errors.New("publication identity changed")
		}
		return nil
	}
	for _, old := range records {
		if old.Command.OperationID == command.OperationID {
			return errors.New("publication operation identity reused")
		}
	}
	s := publicationState{Version: 1, Command: command, CommandSHA256: command.SHA256()}
	if e := c.savePublication(s); e != nil {
		return e
	}
	return c.flushPublication(ctx, s, settings, runtime, socket)
}

// The caller cancels and joins this worker before closing the client or backend.
// Report only an explicit storage refusal on this pass. A deferred retry
// makes no write and carries no fresh evidence of the provider's capacity.
func (c *Client) RunPublicationWorker(ctx context.Context, onError func(storageFull bool)) {
	c.publicationWorkers.Add(1)
	defer c.publicationWorkers.Add(-1)
	for ctx.Err() == nil {
		run, cancel := context.WithTimeout(ctx, 30*time.Minute)
		e := c.ReconcilePublications(run)
		cancel()
		if e != nil && ctx.Err() == nil {
			full := errors.Is(e, snapshotstore.ErrStorageFull)
			if full {
				c.publicationStorageFull.Add(1)
			}
			if onError != nil {
				onError(full)
			}
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Encoder compatibility gates new source work only. Historical command validity,
// manifest verification and terminal cleanup must survive an encoder upgrade.
func publicationEncoderCompatible(command hostruntime.ExportCommand, toolchain string) bool {
	if command.PublicationFormat == nil {
		return command.Version == 1
	}
	return command.Version == 2 && command.PublicationFormat.Valid() && command.PublicationFormat.EncoderProfile == snapshotexport.EncoderProfileV2 && toolchain == "go1.27.3"
}
