package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

const publicationInboxLimit = 1024

type publicationState struct {
	Version              int                                         `json:"version"`
	Command              hostruntime.ExportCommand                   `json:"command"`
	CommandSHA256        string                                      `json:"command_sha256"`
	Intent               bool                                        `json:"intent"`
	Prepared             *hostruntime.ExportStatus                   `json:"prepared,omitempty"`
	Result               *machines.PublicationResult                 `json:"result,omitempty"`
	Completion           *machines.PublicationCompletion             `json:"completion,omitempty"`
	HelperReleased       *hostruntime.ExportStatus                   `json:"helper_released,omitempty"`
	Released             *machines.PublicationCompletion             `json:"released,omitempty"`
	Cancellation         *machines.PublicationCancellation           `json:"cancellation,omitempty"`
	Drained              bool                                        `json:"drained,omitempty"`
	CancelCompletion     *machines.PublicationCancellationCompletion `json:"cancel_completion,omitempty"`
	CancelHelperReleased *hostruntime.ExportStatus                   `json:"cancel_helper_released,omitempty"`
	CancelReleased       *machines.PublicationCancellationCompletion `json:"cancel_released,omitempty"`
}

func validPublicationCompletion(v machines.PublicationCompletion, s publicationState, released bool) bool {
	if s.Result == nil || v.PublicationID != s.Command.PublicationID || v.OperationID != s.Command.OperationID || v.CommandSHA256 != s.CommandSHA256 || !v.Decision.ValidFor(s.Command) || v.Decision.Outcome != "verified" || v.Decision.ManifestSHA256 != s.Result.ManifestSHA256 || v.CompletedAt.IsZero() {
		return false
	}
	if released {
		return s.HelperReleased != nil && s.Completion != nil && v.State == "released" && v.ReleasedAt != nil && !v.ReleasedAt.Before(v.CompletedAt) && v.CompletedAt.Equal(s.Completion.CompletedAt) && v.Decision.SHA256() == s.Completion.Decision.SHA256()
	}
	return v.State == "verified" && v.ReleasedAt == nil || v.State == "released" && v.ReleasedAt != nil && !v.ReleasedAt.Before(v.CompletedAt)
}
func validPublicationState(s publicationState) bool {
	if s.Version != 1 || !s.Command.Valid() || s.CommandSHA256 != s.Command.SHA256() {
		return false
	}
	if s.Cancellation != nil {
		if !s.Cancellation.ValidFor(s.Command) || s.Completion != nil || s.HelperReleased != nil || s.Released != nil {
			return false
		}
	} else if s.Drained || s.CancelCompletion != nil || s.CancelHelperReleased != nil || s.CancelReleased != nil {
		return false
	}
	if s.CancelCompletion != nil && !validPublicationCancellationCompletion(*s.CancelCompletion, s, false) {
		return false
	}
	if s.CancelHelperReleased != nil && (s.CancelCompletion == nil || !s.CancelHelperReleased.ValidFor(s.Command) || s.CancelHelperReleased.State != "released" || s.CancelHelperReleased.Decision == nil || s.CancelHelperReleased.Decision.SHA256() != s.CancelCompletion.Decision.SHA256()) {
		return false
	}
	if s.CancelReleased != nil && !validPublicationCancellationCompletion(*s.CancelReleased, s, true) {
		return false
	}
	if s.Prepared != nil && (!s.Intent || !s.Prepared.ValidFor(s.Command) || s.Prepared.State != "prepared") {
		return false
	}
	if s.Result != nil && (!s.Intent || s.Result.Command.SHA256() != s.CommandSHA256 || !qualificationHex64.MatchString(s.Result.ManifestSHA256)) {
		return false
	}
	if s.Completion != nil && !validPublicationCompletion(*s.Completion, s, false) {
		return false
	}
	if s.HelperReleased != nil && (s.Completion == nil || !s.HelperReleased.ValidFor(s.Command) || s.HelperReleased.State != "released" || s.HelperReleased.Decision == nil || s.HelperReleased.Decision.SHA256() != s.Completion.Decision.SHA256()) {
		return false
	}
	return s.Released == nil || validPublicationCompletion(*s.Released, s, true)
}
func publicationAdvance(old, next publicationState) bool {
	if old.CommandSHA256 != next.CommandSHA256 || old.Intent && !next.Intent || old.Drained && !next.Drained {
		return false
	}
	// Persisted receipts are immutable. Retry may only append later proof layers.
	for _, pair := range [][2]any{{old.Prepared, next.Prepared}, {old.Result, next.Result}, {old.Completion, next.Completion}, {old.HelperReleased, next.HelperReleased}, {old.Released, next.Released}, {old.Cancellation, next.Cancellation}, {old.CancelCompletion, next.CancelCompletion}, {old.CancelHelperReleased, next.CancelHelperReleased}, {old.CancelReleased, next.CancelReleased}} {
		a, _ := json.Marshal(pair[0])
		if string(a) == "null" {
			continue
		}
		b, _ := json.Marshal(pair[1])
		if string(a) != string(b) {
			return false
		}
	}
	return true
}
func (c *Client) savePublication(s publicationState) error {
	if !validPublicationState(s) {
		return errors.New("invalid publication journal state")
	}
	dir := filepath.Join(c.cfg.StateDirectory, "publications")
	if e := c.ensureCommandInbox(dir); e != nil {
		return e
	}
	path := filepath.Join(dir, s.Command.PublicationID+".json")
	previous, e := readFileState(path)
	if e == nil {
		var old publicationState
		if decodeCommandFile(previous, &old) != nil || !validPublicationState(old) || !publicationAdvance(old, s) {
			return errors.New("publication journal regression or identity change")
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > 65536 {
		return errors.New("publication journal exceeds bound")
	}
	f, e := os.CreateTemp(dir, ".pending-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = os.Rename(name, path); e != nil {
		return e
	}
	return syncQualificationDir(dir)
}
func (c *Client) readPublications(ctx context.Context) (map[string]publicationState, error) {
	out := map[string]publicationState{}
	dir := filepath.Join(c.cfg.StateDirectory, "publications")
	if e := commandDirectorySafe(dir); os.IsNotExist(e) {
		return out, nil
	} else if e != nil {
		return nil, e
	}
	f, e := os.Open(dir)
	if e != nil {
		return nil, e
	}
	entries, e := f.ReadDir(publicationInboxLimit*2 + 1)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(entries) > publicationInboxLimit*2 {
		return nil, errors.New("publication journal directory exceeds bound")
	}
	operations := map[string]bool{}
	for _, entry := range entries {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		path := filepath.Join(dir, entry.Name())
		raw, e := readFileState(path)
		if e != nil {
			return nil, e
		}
		if strings.HasPrefix(entry.Name(), ".pending-") {
			if e = os.Remove(path); e != nil {
				return nil, e
			}
			continue
		}
		var s publicationState
		if !strings.HasSuffix(entry.Name(), ".json") || decodeCommandFile(raw, &s) != nil || !validPublicationState(s) || entry.Name() != s.Command.PublicationID+".json" || operations[s.Command.OperationID] {
			return nil, errors.New("invalid publication journal binding")
		}
		operations[s.Command.OperationID] = true
		out[s.Command.PublicationID] = s
	}
	if len(out) > publicationInboxLimit {
		return nil, errors.New("publication lifetime identity limit exceeded")
	}
	return out, syncQualificationDir(dir)
}
