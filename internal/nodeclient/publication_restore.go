package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

type PublicationRestoreRuntime struct {
	Abort       func(context.Context, string, machines.Command, hostruntime.PublicationImportAbort, executiongrant.Grant) (hostruntime.PublicationImportAbortReceipt, error)
	AbortLookup func(context.Context, string, machines.Command, hostruntime.PublicationImportAbort) (hostruntime.PublicationImportAbortReceipt, bool, error)
	Begin       func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error)
	Lookup      func(context.Context, string, machines.Command) (hostruntime.PublicationImportStatus, bool, error)
	Writer      func(context.Context, string, machines.Command, string, func(context.Context) (executiongrant.Grant, error)) (io.WriterAt, error)
	Seal        func(context.Context, string, machines.Command, executiongrant.Grant) (hostruntime.PublicationImportStatus, error)
}

func (c *Client) SetPublicationRestoreRuntime(runtime PublicationRestoreRuntime) error {
	if runtime.Begin == nil || runtime.Lookup == nil || runtime.Writer == nil || runtime.Seal == nil {
		return errors.New("incomplete publication restore runtime")
	}
	c.publicationRestoreMu.Lock()
	defer c.publicationRestoreMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.publicationRestoreRuntime = runtime
	return nil
}

type publicationRestoreState struct {
	AbortSuperseded *machines.PublicationRestoreAbort          `json:"abort_superseded,omitempty"`
	Abort           *hostruntime.PublicationImportAbort        `json:"abort,omitempty"`
	Drained         bool                                       `json:"drained,omitempty"`
	AbortCompletion *machines.PublicationRestoreAbort          `json:"abort_completion,omitempty"`
	AbortReceipt    *hostruntime.PublicationImportAbortReceipt `json:"abort_receipt,omitempty"`
	AbortReleased   *machines.PublicationRestoreAbort          `json:"abort_released,omitempty"`
	Version         int                                        `json:"version"`
	Spec            hostruntime.PublicationRestoreSpec         `json:"spec"`
	Prepared        *hostruntime.PublicationImportStatus       `json:"prepared,omitempty"`
}

func (s publicationRestoreState) valid() bool {
	if s.AbortSuperseded != nil && (s.AbortReleased != nil || s.Abort == nil || !validPublicationRestoreAbortSuperseded(*s.AbortSuperseded, s)) {
		return false
	}
	if s.Abort != nil {
		if !s.Abort.ValidFor(s.Spec) {
			return false
		}
	} else if s.Drained || s.AbortCompletion != nil || s.AbortReceipt != nil || s.AbortReleased != nil || s.AbortSuperseded != nil {
		return false
	}
	if s.AbortCompletion != nil && !validPublicationRestoreAbortCompletion(*s.AbortCompletion, s, false) {
		return false
	}
	if s.AbortReceipt != nil && (s.AbortCompletion == nil || !s.AbortReceipt.ValidFor(*s.Abort)) {
		return false
	}
	if s.AbortReleased != nil && !validPublicationRestoreAbortCompletion(*s.AbortReleased, s, true) {
		return false
	}
	return s.Version == 1 && s.Spec.Valid() && (s.Prepared == nil || s.Prepared.ValidFor(s.Spec) && s.Prepared.State == "prepared")
}

// readPublicationRestore reads the record by descriptor beneath the pinned
// state directory (SEC-90).
func (c *Client) readPublicationRestore(command machines.Command) (publicationRestoreState, bool, error) {
	var s publicationRestoreState
	if _, err := command.PublicationRestoreSpec(); err != nil {
		return s, false, err
	}
	dir, err := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "publication-restores"))
	if os.IsNotExist(err) {
		return s, false, nil
	} else if err != nil {
		return s, false, err
	}
	defer dir.Close()
	return c.readPublicationRestoreAt(dir, command)
}

// readPublicationRestoreAt is readPublicationRestore below the journal
// descriptor.
func (c *Client) readPublicationRestoreAt(dir *os.File, command machines.Command) (publicationRestoreState, bool, error) {
	var s publicationRestoreState
	spec, err := command.PublicationRestoreSpec()
	if err != nil {
		return s, false, err
	}
	raw, err := readFileStateAt(dir, command.OperationID+".json")
	if os.IsNotExist(err) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	if decodeCommandFile(raw, &s) != nil || !s.valid() {
		return s, false, errors.New("invalid publication restore journal")
	}
	expected, _ := json.Marshal(spec)
	actual, _ := json.Marshal(s.Spec)
	if string(expected) != string(actual) {
		return s, false, errors.New("publication restore journal identity changed")
	}
	return s, true, nil
}
func (c *Client) savePublicationRestore(command machines.Command, s publicationRestoreState) error {
	if !s.valid() {
		return errors.New("invalid publication restore state")
	}
	expected, err := command.PublicationRestoreSpec()
	if err != nil {
		return err
	}
	a, _ := json.Marshal(expected)
	b, _ := json.Marshal(s.Spec)
	if string(a) != string(b) {
		return errors.New("publication restore command differs")
	}
	// The journal is created, checked, read and written by descriptor
	// beneath the pinned state directory (SEC-90).
	dir, err := c.ensureCommandJournal("publication-restores")
	if err != nil {
		return err
	}
	defer dir.Close()
	old, found, err := c.readPublicationRestoreAt(dir, command)
	if err != nil {
		return err
	}
	if found && old.Prepared != nil {
		a, _ = json.Marshal(old.Prepared)
		b, _ = json.Marshal(s.Prepared)
		if string(a) != string(b) {
			return errors.New("publication restore receipt changed")
		}
	}
	if found {
		if old.Drained && !s.Drained {
			return errors.New("publication restore drain regressed")
		}
		for _, pair := range [][2]any{{old.Abort, s.Abort}, {old.AbortCompletion, s.AbortCompletion}, {old.AbortReceipt, s.AbortReceipt}, {old.AbortReleased, s.AbortReleased}, {old.AbortSuperseded, s.AbortSuperseded}} {
			a, _ := json.Marshal(pair[0])
			if string(a) == "null" {
				continue
			}
			b, _ := json.Marshal(pair[1])
			if string(a) != string(b) {
				return errors.New("publication restore abort receipt changed")
			}
		}
	}
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > 65536 {
		return errors.New("publication restore journal exceeds bound")
	}
	return publishJournalRecordAt(dir, command.OperationID+".json", raw)
}
func (c *Client) publicationRestorePrepared(command machines.Command) (bool, error) {
	if command.Version != 4 || command.Action != "machine.restore.publication" {
		return true, nil
	}
	s, found, err := c.readPublicationRestore(command)
	return found && s.Prepared != nil && s.Abort == nil, err
}
func (c *Client) publicationRestoreGrant(ctx context.Context, command machines.Command, scope string) (executiongrant.Grant, error) {
	var grant executiongrant.Grant
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := c.execPost(call, "/v1/nodes/publication-restores/authorize", map[string]string{"operation_id": command.OperationID, "command_sha256": command.SHA256(), "scope": scope}, &grant); err != nil {
		return grant, err
	}
	p := grant.Payload
	now := time.Now()
	if p.Scope != scope || p.CommandSHA256 != command.SHA256() || p.OperationID != command.OperationID || p.NodeID != command.NodeID || p.NodeGenerationSHA256 != command.NodeGeneration || p.IssuedAt.IsZero() || p.IssuedAt.After(now.Add(time.Second)) || !now.Before(p.ExpiresAt) || p.ExpiresAt.Sub(p.IssuedAt) > executiongrant.MaxLifetime {
		return executiongrant.Grant{}, errors.New("invalid publication restore authority")
	}
	return grant, nil
}
func (c *Client) importPublicationBytes(ctx context.Context, command machines.Command, settings publicationBackendSettings, runtime PublicationRestoreRuntime, socket string) error {
	spec, err := command.PublicationRestoreSpec()
	if err != nil {
		return restoreStage(PublicationRestoreJournal, err)
	}
	s, found, err := c.readPublicationRestore(command)
	if err != nil {
		return restoreStage(PublicationRestoreJournal, err)
	}
	if found && s.Prepared != nil {
		return nil
	}
	if !found {
		s = publicationRestoreState{Version: 1, Spec: spec}
		if err = c.savePublicationRestore(command, s); err != nil {
			return restoreStage(PublicationRestoreJournal, err)
		}
	}
	if runtime.Lookup == nil || runtime.Begin == nil || runtime.Writer == nil || runtime.Seal == nil || socket == "" {
		return restoreStage(PublicationRestoreHelper, errors.New("publication restore helper unavailable"))
	}
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	status, exists, err := runtime.Lookup(call, socket, command)
	cancel()
	if err != nil {
		return restoreStage(PublicationRestoreHelper, err)
	}
	if exists && !status.ValidFor(spec) {
		return restoreStage(PublicationRestoreHelper, errors.New("publication import identity mismatch"))
	}
	if exists && status.State == "prepared" {
		s.Prepared = &status
		return restoreStage(PublicationRestoreJournal, c.savePublicationRestore(command, s))
	}
	release, gateErr := c.acquirePublicationTransfer(ctx)
	if gateErr != nil {
		return gateErr
	}
	defer release()
	source := spec.Source
	if settings.Open == nil || !settings.Identity.Enabled || settings.Identity.ID != source.BackendID || settings.Identity.ConfigSHA256 != source.BackendConfigSHA256 || settings.Identity.Scope != source.BackendScope {
		return restoreStage(PublicationRestoreBackendUnavailable, errors.New("publication restore backend unavailable or changed"))
	}
	backend, closeBackend, err := settings.Open(ctx)
	if err != nil {
		return restoreStage(PublicationRestoreBackendUnavailable, err)
	}
	if closeBackend != nil {
		defer closeBackend()
	}
	engine, err := snapshotpublication.New(backend)
	if err != nil {
		return restoreStage(PublicationRestoreBackendUnavailable, err)
	}
	// Authenticate the immutable catalog pin before creating scratch files, then
	// enforce it again inside reconstruction using exactly one manifest read.
	publication, err := engine.LookupVersioned(ctx, source.SourceSpec(), source.PublicationID, source.EffectiveManifestVersion())
	if err != nil {
		return restoreStage(PublicationRestoreStoreUnreadable, err)
	}
	if publication.ManifestSHA256 != source.PublicationManifestSHA256 {
		return errPublicationRestorePin
	}
	grant, err := c.publicationRestoreGrant(ctx, command, executiongrant.PublicationRestoreBeginScope)
	if err != nil {
		return restoreStage(PublicationRestoreAuthority, err)
	}
	call, cancel = context.WithTimeout(ctx, 10*time.Second)
	status, err = runtime.Begin(call, socket, command, grant)
	cancel()
	if err != nil {
		return restoreStage(PublicationRestoreHelper, err)
	}
	if !status.ValidFor(spec) {
		return restoreStage(PublicationRestoreHelper, errors.New("invalid publication import begin receipt"))
	}
	if status.State == "prepared" {
		s.Prepared = &status
		return restoreStage(PublicationRestoreJournal, c.savePublicationRestore(command, s))
	}
	refresh := func(ctx context.Context) (executiongrant.Grant, error) {
		grant, err := c.publicationRestoreGrant(ctx, command, executiongrant.PublicationRestoreWriteScope)
		return grant, restoreStage(PublicationRestoreAuthority, err)
	}
	root, err := runtime.Writer(ctx, socket, command, "root", refresh)
	if err != nil {
		return restoreStage(PublicationRestoreHelper, err)
	}
	data, err := runtime.Writer(ctx, socket, command, "data", refresh)
	if err != nil {
		return restoreStage(PublicationRestoreHelper, err)
	}
	if root == nil || data == nil {
		return restoreStage(PublicationRestoreHelper, errors.New("publication restore writer unavailable"))
	}
	if _, err = engine.RestoreVersionedPinnedToScratch(ctx, source.SourceSpec(), source.PublicationID, source.EffectiveManifestVersion(), source.PublicationManifestSHA256, publicationRestoreHelperWriter{root}, publicationRestoreHelperWriter{data}); err != nil {
		return restoreStage(PublicationRestoreStoreUnreadable, err)
	}
	grant, err = c.publicationRestoreGrant(ctx, command, executiongrant.PublicationRestoreSealScope)
	if err != nil {
		return restoreStage(PublicationRestoreAuthority, err)
	}
	call, cancel = context.WithTimeout(ctx, 10*time.Second)
	status, err = runtime.Seal(call, socket, command, grant)
	cancel()
	if err != nil {
		return restoreStage(PublicationRestoreHelper, err)
	}
	if !status.ValidFor(spec) || status.State != "prepared" {
		return restoreStage(PublicationRestoreHelper, errors.New("publication import not prepared"))
	}
	s.Prepared = &status
	return restoreStage(PublicationRestoreJournal, c.savePublicationRestore(command, s))
}

// Audit the bounded namespace only under publicationRestoreMu. Lifecycle reads
// never remove temporary files, so they cannot race an atomic journal write.
func (c *Client) auditPublicationRestores(ctx context.Context, commands map[string]machines.Command) error {
	// Listed, repaired and fsynced by descriptor beneath the pinned state
	// directory (SEC-90).
	dir, err := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "publication-restores"))
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(2049)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(entries) > 2048 {
		return errors.New("publication restore journal exceeds retention bound")
	}
	records := 0
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return err
		}
		if strings.HasPrefix(entry.Name(), ".pending-") {
			if _, err = readFileStateAt(dir, entry.Name()); err != nil {
				return err
			}
			if err = unlinkJournalAt(dir, entry.Name()); err != nil {
				return err
			}
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		command, ok := commands[id]
		if !ok || !qualificationHex32.MatchString(id) || entry.Name() != id+".json" || command.Version != 4 || command.Action != "machine.restore.publication" {
			return errors.New("publication restore journal lacks command binding")
		}
		if _, found, err := c.readPublicationRestoreAt(dir, command); err != nil || !found {
			if err != nil {
				return err
			}
			return errors.New("publication restore journal disappeared")
		}
		records++
	}
	if records > 1024 {
		return errors.New("publication restore lifetime identity limit exceeded")
	}
	return syncJournal(dir)
}

// ReconcilePublicationRestores makes one pass over the node's received
// publication restores in operation-ID order. A restore that fails is recorded
// with a typed class and the pass goes on to the next restore (SNP-56 (c)); a
// failed import is reported to the control plane, which counts the terminal
// classes and at the bound requests the abort (SNP-56 (a)); at
// most one import runs per pass, so admission stays serial. A failed import is
// deferred with a per-operation backoff; abort handling never is. The returned
// error carries every failure as a PublicationRestoreFailure.
func (c *Client) ReconcilePublicationRestores(ctx context.Context) error {
	return c.reconcilePublicationRestores(ctx, nil)
}

func (c *Client) reconcilePublicationRestores(ctx context.Context, recovered *[]PublicationRestoreFailure) error {
	c.publicationRestoreMu.Lock()
	defer c.publicationRestoreMu.Unlock()
	c.mu.Lock()
	enabled := c.lock != nil && c.cfg.PublicationReconciliation
	node, socket, settings, runtime := c.state.NodeID, c.cfg.HelperSocket, c.publicationBackend, c.publicationRestoreRuntime
	c.mu.Unlock()
	// The inbox is guarded by lifecycleMu (publicationRestoreMu ranks above it).
	c.lifecycleMu.Lock()
	commands, receipts, err := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	c.lifecycleMu.Unlock()
	if !enabled {
		return nil
	}
	if err != nil {
		return c.publicationRestoreFailed("", err, PublicationRestoreJournal, false)
	}
	if err = c.auditPublicationRestores(ctx, commands); err != nil {
		return c.publicationRestoreFailed("", err, PublicationRestoreJournal, false)
	}
	for id := range c.publicationRestoreFailures {
		if _, ok := commands[id]; !ok {
			delete(c.publicationRestoreFailures, id)
		}
	}
	ids := make([]string, 0, len(receipts))
	for id := range receipts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	now := c.publicationRestoreTime()
	var failures []error
	for _, id := range ids {
		command := commands[id]
		if command.Version != 4 || command.Action != "machine.restore.publication" {
			continue
		}
		if !command.Valid() || command.NodeID != node || !validCommandReceipt(receipts[id], command) {
			return errors.Join(append(failures, c.publicationRestoreFailed("", errors.New("invalid received publication restore"), PublicationRestoreJournal, false))...)
		}
		if err = ctx.Err(); err != nil {
			break
		}
		// A report the control plane did not acknowledge last pass goes
		// first, so a new failure never hides an older one it counts.
		flushPending := func() {
			if f := c.flushPublicationRestoreReport(ctx, command); f != nil && f.Terminal && recovered != nil {
				*recovered = append(*recovered, *f)
			}
		}
		flushPending()
		done, imported, err := c.reconcilePublicationRestore(ctx, command, settings, runtime, socket, now)
		if err != nil {
			failure := c.publicationRestoreFailed(id, err, PublicationRestoreInternal, imported)
			if imported {
				if f := c.flushPublicationRestoreReport(ctx, command); f != nil {
					failure.failure = *f
				}
			} else {
				// A retry here still belongs to the previous import.
				flushPending()
			}
			failures = append(failures, failure)
		} else if done {
			delete(c.publicationRestoreFailures, id)
		}
		if imported {
			break
		}
	}
	return errors.Join(append(failures, ctx.Err())...)
}

// reconcilePublicationRestore handles one restore. done permits dropping
// the in-memory failure record. imported means an import ran.
func (c *Client) reconcilePublicationRestore(ctx context.Context, command machines.Command, settings publicationBackendSettings, runtime PublicationRestoreRuntime, socket string, now time.Time) (done, imported bool, err error) {
	state, found, err := c.readPublicationRestore(command)
	if err != nil {
		return false, false, restoreStage(PublicationRestoreJournal, err)
	}
	// Abort can finish while the failure endpoint is unavailable. Keep
	// trying the original report without repeating release or import.
	record := c.publicationRestoreFailures[command.OperationID]
	ackPending := record != nil && record.report != nil
	if found && (state.AbortReleased != nil || state.AbortSuperseded != nil) {
		return !ackPending, false, nil
	}
	if handled, err := c.reconcilePublicationRestoreAbort(ctx, command, runtime, socket); err != nil || handled {
		return handled && err == nil && !ackPending, false, restoreStage(PublicationRestoreAbortFailed, err)
	}
	prepared, err := c.publicationRestorePrepared(command)
	if err != nil {
		return false, false, restoreStage(PublicationRestoreJournal, err)
	}
	if prepared {
		return true, false, nil
	}
	if c.publicationRestoreDeferred(command.OperationID, now) {
		return false, false, nil
	}
	if err = c.importPublication(ctx, command, settings, runtime, socket); err != nil {
		return false, true, err
	}
	return true, true, nil
}

// RunPublicationRestoreWorker reports every failed pass with its typed,
// secret-free failures; the raw error text is never passed out.
func (c *Client) RunPublicationRestoreWorker(ctx context.Context, onError func([]PublicationRestoreFailure)) {
	c.RunPublicationRestoreWorkerWithRecovery(ctx, onError, nil)
}

// RunPublicationRestoreWorkerWithRecovery also reports delayed terminal
// acknowledgements after unlocking, independently of this pass's failures.
func (c *Client) RunPublicationRestoreWorkerWithRecovery(ctx context.Context, onError func([]PublicationRestoreFailure), onRecovered func(PublicationRestoreFailure)) {
	for ctx.Err() == nil {
		job, cancel := context.WithTimeout(ctx, 30*time.Minute)
		var recovered []PublicationRestoreFailure
		err := c.reconcilePublicationRestores(job, &recovered)
		cancel()
		if onRecovered != nil {
			for _, f := range recovered {
				onRecovered(f)
			}
		}
		if err != nil && ctx.Err() == nil && onError != nil {
			onError(publicationRestoreFailuresOf(err))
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
