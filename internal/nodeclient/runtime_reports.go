package nodeclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type runtimeReportState struct {
	Version int                          `json:"version"`
	Report  machines.RuntimeObservation  `json:"report"`
	Receipt *machines.ObservationReceipt `json:"receipt,omitempty"`
}
type RuntimeLookup func(context.Context, string, string) (*hostruntime.PersistentStatus, error)

func (c *Client) SetRuntimeLookup(lookup RuntimeLookup) {
	c.setLifecycleHook(func() { c.runtimeLookup = lookup })
}
func (c *Client) runtimeReportsDir() string {
	return filepath.Join(c.cfg.StateDirectory, "runtime-reports")
}
func validReportReceipt(r machines.ObservationReceipt, in machines.RuntimeObservation, command machines.Command) bool {
	return r.ReportKey == in.ReportKey && r.OperationID == in.OperationID && r.NodeID == command.NodeID && r.CommandSHA == in.CommandSHA256 && r.ReportedState == in.Status.State && ((r.ReservationsHeld && (r.ObservedState == "pending" || r.ObservedState == "running" || r.ObservedState == "stopped")) || (!r.ReservationsHeld && !r.Applied && r.ObservedState == "deleted")) && r.MachineID == command.MachineID && !r.ReceivedAt.IsZero()
}
func (c *Client) readRuntimeReports(commands map[string]machines.Command) (map[string]runtimeReportState, error) {
	records := map[string]runtimeReportState{}
	// The outbox is read, repaired and fsynced by descriptor beneath the
	// pinned state directory (SEC-90).
	dir, e := openCommandJournal(c.runtimeReportsDir())
	if os.IsNotExist(e) {
		return records, nil
	} else if e != nil {
		return nil, e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(2049)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(entries) > 2048 {
		return nil, errors.New("runtime report directory exceeds bound")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".pending-") {
			// These are unpublished local replacements: no HTTP request is sent until
			// rename and directory fsync complete. Removing them cannot lose an ACK.
			if _, e := readCommandFileAt(dir, name); e != nil {
				return nil, e
			}
			if e := unlinkJournalAt(dir, name); e != nil {
				return nil, e
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			return nil, errors.New("unknown runtime report entry")
		}
		id := strings.TrimSuffix(name, ".json")
		if !qualificationHex32.MatchString(id) {
			return nil, errors.New("invalid runtime report name")
		}
		raw, e := readCommandFileAt(dir, name)
		if e != nil {
			return nil, e
		}
		var r runtimeReportState
		if decodeCommandFile(raw, &r) != nil || r.Version != 1 || r.Report.OperationID != id || !qualificationHex32.MatchString(r.Report.ReportKey) || r.Report.ObservedAt.IsZero() || !r.Report.Status.ValidObservation() || r.Report.Status.OperationID != id || r.Report.Status.CommandSHA256 != r.Report.CommandSHA256 {
			return nil, errors.New("invalid runtime report")
		}
		c, ok := commands[id]
		if !ok || r.Report.CommandSHA256 != c.SHA256() || r.Report.Status.CommandSHA256 != c.SHA256() {
			return nil, errors.New("runtime report assignment changed")
		}
		if r.Receipt != nil && !validReportReceipt(*r.Receipt, r.Report, c) {
			return nil, errors.New("invalid runtime report receipt")
		}
		records[id] = r
	}
	if len(records) > 1024 {
		return nil, errors.New("runtime report retention required")
	}
	return records, syncJournal(dir)
}

// saveRuntimeReport publishes the report below the outbox descriptor,
// created and opened beneath the pinned state directory (SEC-90).
func (c *Client) saveRuntimeReport(record runtimeReportState) error {
	dir, e := c.ensureCommandJournal("runtime-reports")
	if e != nil {
		return e
	}
	defer dir.Close()
	raw, e := json.Marshal(record)
	if e != nil || len(raw) > 65536 {
		return errors.New("runtime report exceeds bound")
	}
	return publishJournalRecordAt(dir, record.Report.OperationID+".json", raw)
}

// checkReportedStop runs under lifecycleMu, like stop delivery. The
// runtime report can survive independently of the stop outbox. Compare
// terminal evidence before publishing or replaying a pending observation:
// the control plane cannot replace an already applied stopped status.
func (c *Client) checkReportedStop(status hostruntime.PersistentStatus, command machines.Command) error {
	if status.State != "stopped" {
		return nil
	}
	dir, err := openCommandJournal(filepath.Join(c.cfg.StateDirectory, "runtime-stops"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	stop, exists, err := readStopRecordAt(dir, command)
	if err != nil || !exists {
		return err
	}
	if status.Shutdown != nil && status.Shutdown.StopOperationID != stop.StopOperationID {
		return errors.New("shutdown observation belongs to another stop")
	}
	if stop.Status != nil {
		// CompleteStop compares the entire serialized status, including
		// the original timestamp and any optional shutdown evidence.
		expected, err := json.Marshal(stop.Status)
		if err != nil {
			return err
		}
		actual, err := json.Marshal(status)
		if err != nil || !bytes.Equal(expected, actual) {
			return errors.New("runtime observation differs from stop proof")
		}
	}
	return nil
}

// A same-RAM resume must still identify the guest that was suspended.
// ValidObservation checks that the helper's fields agree with each other,
// but a different boot can supply internally consistent readiness evidence.
// Cold recovery starts a new boot. A cleaned failed start carries no boot
// identity and must remain reportable as a terminal observation.
func matchesCheckpointRuntime(s hostruntime.PersistentStatus, command machines.Command) bool {
	if s.GuestBootID == "" {
		return true
	}
	var m *checkpoint.Manifest
	var profile string
	var issued time.Time
	switch {
	case command.CheckpointResume != nil:
		r := command.CheckpointResume
		m, profile, issued = &r.Manifest, r.ProfileSHA256, r.IssuedAt
	case command.CheckpointTransition != nil:
		r := command.CheckpointTransition
		m, profile, issued = &r.Manifest, r.ProfileSHA256, r.IssuedAt
	default:
		return true
	}
	return s.GuestBootID == m.Source.GuestBootID && s.NetworkMode == m.Source.NetworkMode &&
		s.ProfileSHA256 == profile && !s.StartedAt.Before(issued) &&
		s.RuntimeProfile != nil && *s.RuntimeProfile == m.Resources && s.RuntimeProfileSHA256 == m.Source.RuntimeProfileSHA256
}

func (c *Client) flushRuntimeReport(ctx context.Context, r runtimeReportState, command machines.Command) (runtimeReportState, error) {
	if r.Receipt != nil {
		return r, nil
	}
	if !matchesCheckpointRuntime(r.Report.Status, command) {
		return r, errors.New("runtime observation differs from checkpoint resume")
	}
	if err := c.checkReportedStop(r.Report.Status, command); err != nil {
		return r, err
	}
	// Publish new reports and re-publish interrupted renames durably
	// before an external acknowledgement.
	if e := c.saveRuntimeReport(r); e != nil {
		return r, e
	}
	var response struct {
		Receipt  machines.ObservationReceipt `json:"receipt"`
		Replayed bool                        `json:"replayed"`
	}
	if e := c.post(ctx, "/v1/nodes/commands/observe", r.Report, &response, true); e != nil {
		return r, e
	}
	if !validReportReceipt(response.Receipt, r.Report, command) {
		return r, errors.New("invalid runtime observation receipt")
	}
	response.Receipt.ReceivedAt = response.Receipt.ReceivedAt.UTC()
	r.Receipt = &response.Receipt
	return r, c.saveRuntimeReport(r)
}
func (c *Client) reportRuntime(ctx context.Context, status hostruntime.PersistentStatus, command machines.Command) error {
	capturedAt := time.Now().UTC()
	if !status.ValidObservation() || status.CommandSHA256 != command.SHA256() || status.OperationID != command.OperationID || !matchesCheckpointRuntime(status, command) {
		return errors.New("invalid runtime evidence")
	}
	commands, receipts, e := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if e != nil {
		return e
	}
	if r, ok := receipts[command.OperationID]; !ok || !validCommandReceipt(r, command) {
		return errors.New("received assignment required")
	}
	records, e := c.readRuntimeReports(commands)
	if e != nil {
		return e
	}
	if old, ok := records[command.OperationID]; ok {
		if old.Receipt == nil {
			old, e = c.flushRuntimeReport(ctx, old, command)
			if e != nil {
				return e
			}
		}
		a, _ := json.Marshal(old.Report.Status)
		b, _ := json.Marshal(status)
		if bytes.Equal(a, b) && (status.State == "stopped" || (time.Since(old.Report.ObservedAt) >= 0 && time.Since(old.Report.ObservedAt) < 15*time.Second)) {
			return nil
		}
	} else if len(records) >= 1024 {
		return errors.New("runtime report retention required")
	}
	var key [16]byte
	if _, e = rand.Read(key[:]); e != nil {
		return e
	}
	r := runtimeReportState{Version: 1, Report: machines.RuntimeObservation{ReportKey: hex.EncodeToString(key[:]), OperationID: command.OperationID, CommandSHA256: command.SHA256(), ObservedAt: capturedAt, Status: status}}
	_, e = c.flushRuntimeReport(ctx, r, command)
	return e
}

// ReconcileRuntimes drains saved reports before asking the helper for actual
// current ownership. It never interprets a saved startup receipt as liveness.
func (c *Client) ReconcileRuntimes(ctx context.Context) error {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.lock == nil || c.cfg.HelperSocket == "" || c.runtimeLookup == nil {
		return errors.New("runtime reconciliation unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	commands, receipts, e := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
	if e != nil {
		return e
	}
	deletions, e := c.drainDeletions(ctx, commands, receipts)
	var failures []error
	if e != nil {
		failures = append(failures, e)
		if deletions == nil {
			return e
		}
	}
	records, e := c.readRuntimeReports(commands)
	if e != nil {
		return e
	}
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, e = c.flushRuntimeReport(ctx, records[id], commands[id]); e != nil {
			failures = append(failures, e)
			continue
		}
	}
	ids = ids[:0]
	for id := range commands {
		if _, ok := receipts[id]; ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, deleted := deletions[id]; deleted {
			continue
		}
		status, e := c.runtimeLookup(ctx, c.cfg.HelperSocket, id)
		if suspended, err := suspendedLookup(e, commands[id]); suspended {
			continue
		} else if err != nil {
			// INS-40: a helper 409 with a typed VMM exit class is reported
			// once to the CP as evidence; the failure stands either way.
			c.reportVMMExit(ctx, commands[id], err)
			failures = append(failures, err)
			continue
		}
		if status == nil {
			continue
		}
		if e = c.reportRuntime(ctx, *status, commands[id]); e != nil {
			failures = append(failures, e)
			continue
		}
	}
	c.pruneVMMExits(commands)
	return errors.Join(failures...)
}
