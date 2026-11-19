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

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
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
func (c *Client) readPublicationRestore(command machines.Command) (publicationRestoreState, bool, error) {
	var s publicationRestoreState
	spec, err := command.PublicationRestoreSpec()
	if err != nil {
		return s, false, err
	}
	dir := filepath.Join(c.cfg.StateDirectory, "publication-restores")
	if err = commandDirectorySafe(dir); os.IsNotExist(err) {
		return s, false, nil
	} else if err != nil {
		return s, false, err
	}
	raw, err := readFileState(filepath.Join(dir, command.OperationID+".json"))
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
	old, found, err := c.readPublicationRestore(command)
	if err != nil {
		return err
	}
	expected, _ := command.PublicationRestoreSpec()
	a, _ := json.Marshal(expected)
	b, _ := json.Marshal(s.Spec)
	if string(a) != string(b) {
		return errors.New("publication restore command differs")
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
	dir := filepath.Join(c.cfg.StateDirectory, "publication-restores")
	if err = c.ensureCommandInbox(dir); err != nil {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > 65536 {
		return errors.New("publication restore journal exceeds bound")
	}
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(name, filepath.Join(dir, command.OperationID+".json")); err != nil {
		return err
	}
	return syncQualificationDir(dir)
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
		return err
	}
	s, found, err := c.readPublicationRestore(command)
	if err != nil {
		return err
	}
	if found && s.Prepared != nil {
		return nil
	}
	if !found {
		s = publicationRestoreState{Version: 1, Spec: spec}
		if err = c.savePublicationRestore(command, s); err != nil {
			return err
		}
	}
	if runtime.Lookup == nil || runtime.Begin == nil || runtime.Writer == nil || runtime.Seal == nil || socket == "" {
		return errors.New("publication restore helper unavailable")
	}
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	status, exists, err := runtime.Lookup(call, socket, command)
	cancel()
	if err != nil {
		return err
	}
	if exists && !status.ValidFor(spec) {
		return errors.New("publication import identity mismatch")
	}
	if exists && status.State == "prepared" {
		s.Prepared = &status
		return c.savePublicationRestore(command, s)
	}
	release, gateErr := c.acquirePublicationTransfer(ctx)
	if gateErr != nil {
		return gateErr
	}
	defer release()
	source := spec.Source
	if settings.Open == nil || !settings.Identity.Enabled || settings.Identity.ID != source.BackendID || settings.Identity.ConfigSHA256 != source.BackendConfigSHA256 || settings.Identity.Scope != source.BackendScope {
		return errors.New("publication restore backend unavailable or changed")
	}
	backend, closeBackend, err := settings.Open(ctx)
	if err != nil {
		return err
	}
	if closeBackend != nil {
		defer closeBackend()
	}
	engine, err := snapshotpublication.New(backend)
	if err != nil {
		return err
	}
	// Authenticate the immutable catalog pin before creating scratch files, then
	// enforce it again inside reconstruction using exactly one manifest read.
	publication, err := engine.LookupVersioned(ctx, source.SourceSpec(), source.PublicationID, source.EffectiveManifestVersion())
	if err != nil {
		return err
	}
	if publication.ManifestSHA256 != source.PublicationManifestSHA256 {
		return errors.New("publication restore manifest pin differs")
	}
	grant, err := c.publicationRestoreGrant(ctx, command, executiongrant.PublicationRestoreBeginScope)
	if err != nil {
		return err
	}
	call, cancel = context.WithTimeout(ctx, 10*time.Second)
	status, err = runtime.Begin(call, socket, command, grant)
	cancel()
	if err != nil {
		return err
	}
	if !status.ValidFor(spec) {
		return errors.New("invalid publication import begin receipt")
	}
	if status.State == "prepared" {
		s.Prepared = &status
		return c.savePublicationRestore(command, s)
	}
	refresh := func(ctx context.Context) (executiongrant.Grant, error) {
		return c.publicationRestoreGrant(ctx, command, executiongrant.PublicationRestoreWriteScope)
	}
	root, err := runtime.Writer(ctx, socket, command, "root", refresh)
	if err != nil {
		return err
	}
	data, err := runtime.Writer(ctx, socket, command, "data", refresh)
	if err != nil {
		return err
	}
	if _, err = engine.RestoreVersionedPinnedToScratch(ctx, source.SourceSpec(), source.PublicationID, source.EffectiveManifestVersion(), source.PublicationManifestSHA256, root, data); err != nil {
		return err
	}
	grant, err = c.publicationRestoreGrant(ctx, command, executiongrant.PublicationRestoreSealScope)
	if err != nil {
		return err
	}
	call, cancel = context.WithTimeout(ctx, 10*time.Second)
	status, err = runtime.Seal(call, socket, command, grant)
	cancel()
	if err != nil {
		return err
	}
	if !status.ValidFor(spec) || status.State != "prepared" {
		return errors.New("publication import not prepared")
	}
	s.Prepared = &status
	return c.savePublicationRestore(command, s)
}

// Audit the bounded namespace only under publicationRestoreMu. Lifecycle reads
// never remove temporary files, so they cannot race an atomic journal write.
func (c *Client) auditPublicationRestores(ctx context.Context, commands map[string]machines.Command) error {
	dir := filepath.Join(c.cfg.StateDirectory, "publication-restores")
	if err := commandDirectorySafe(dir); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	entries, err := f.ReadDir(2049)
	f.Close()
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
		path := filepath.Join(dir, entry.Name())
		if strings.HasPrefix(entry.Name(), ".pending-") {
			if _, err = readFileState(path); err != nil {
				return err
			}
			if err = os.Remove(path); err != nil {
				return err
			}
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		command, ok := commands[id]
		if !ok || !qualificationHex32.MatchString(id) || entry.Name() != id+".json" || command.Version != 4 || command.Action != "machine.restore.publication" {
			return errors.New("publication restore journal lacks command binding")
		}
		if _, found, err := c.readPublicationRestore(command); err != nil || !found {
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
	return syncQualificationDir(dir)
}

func (c *Client) ReconcilePublicationRestores(ctx context.Context) error {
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
		return err
	}
	if err = c.auditPublicationRestores(ctx, commands); err != nil {
		return err
	}
	ids := make([]string, 0, len(receipts))
	for id := range receipts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		command := commands[id]
		if command.Version != 4 || command.Action != "machine.restore.publication" {
			continue
		}
		if !command.Valid() || command.NodeID != node || !validCommandReceipt(receipts[id], command) {
			return errors.New("invalid received publication restore")
		}
		state, found, err := c.readPublicationRestore(command)
		if err != nil {
			return err
		}
		if found && (state.AbortReleased != nil || state.AbortSuperseded != nil) {
			continue
		}
		if handled, err := c.reconcilePublicationRestoreAbort(ctx, command, runtime, socket); err != nil || handled {
			return err
		}
		prepared, err := c.publicationRestorePrepared(command)
		if err != nil {
			return err
		}
		if prepared {
			continue
		}
		return c.importPublication(ctx, command, settings, runtime, socket)
	}
	return ctx.Err()
}
func (c *Client) RunPublicationRestoreWorker(ctx context.Context, onError func()) {
	for ctx.Err() == nil {
		job, cancel := context.WithTimeout(ctx, 30*time.Minute)
		err := c.ReconcilePublicationRestores(job)
		cancel()
		if err != nil && ctx.Err() == nil && onError != nil {
			onError()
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
