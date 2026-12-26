package serviceinstall

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"strconv"
	"strings"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/idleexit"
)

const (
	nodeJournalMaxBytes = 1 << 20
	nodeJournalMaxLine  = 64 << 10
	nodeJournalMaxRows  = 4096
)

func validNodeJournalCursor(cursor string) bool {
	if len(cursor) == 0 || len(cursor) > 2048 {
		return false
	}
	for i := range len(cursor) {
		if cursor[i] < '!' || cursor[i] > '~' {
			return false
		}
	}
	return true
}

// Only the cursor escapes the pre-start observation. The last row may
// describe the previous invocation's exit, so classify messages only
// after finding this exact anchor again in the subsequent stream.
func nodeJournalAnchor(raw []byte, bootID string, from uint64) (string, error) {
	if len(raw) == 0 || len(raw) > nodeJournalMaxLine+1 || raw[len(raw)-1] != '\n' ||
		bytes.Count(raw, []byte{'\n'}) != 1 || !fsidentity.ValidUUID(bootID) {
		return "", ErrRecoveryRequired
	}
	row, ok := parseNodeJournalRow(raw[:len(raw)-1], strings.ReplaceAll(bootID, "-", ""))
	if !ok || row.usec > from {
		return "", ErrRecoveryRequired
	}
	return row.cursor, nil
}

type nodeJournalRow struct {
	cursor, invocation, message, messageID string
	usec, pid                              uint64
	badJob                                 bool
}

// journalctl uses null for oversized values and arrays for binary or
// repeated fields. Refuse them anywhere, along with duplicate JSON keys.
// Never propagate a decoder error or any message text to the operator.
func parseNodeJournalRow(line []byte, boot string) (nodeJournalRow, bool) {
	var zero nodeJournalRow
	var fields map[string]*string
	if len(line) == 0 || len(line) > nodeJournalMaxLine || bytes.IndexByte(line, '\r') >= 0 ||
		jsonv2.Unmarshal(line, &fields) != nil || fields["_LINE_BREAK"] != nil {
		return zero, false
	}
	for _, v := range fields {
		if v == nil {
			return zero, false
		}
	}
	field := func(name string) string {
		if v := fields[name]; v != nil {
			return *v
		}
		return ""
	}
	row := nodeJournalRow{cursor: field("__CURSOR"), message: field("MESSAGE"), messageID: field("MESSAGE_ID")}
	if !validNodeJournalCursor(row.cursor) || field("_BOOT_ID") != boot ||
		fields["MESSAGE_ID"] != nil && !upgradeID.MatchString(row.messageID) ||
		strings.TrimSpace(row.message) == "" || strings.ContainsAny(row.message, "\x00\r\n") {
		return zero, false
	}
	number := func(key string, bits int) (uint64, bool) {
		raw := field(key)
		n, err := strconv.ParseUint(raw, 10, bits)
		return n, err == nil && n > 0 && strconv.FormatUint(n, 10) == raw
	}
	var ok bool
	if row.usec, ok = number("__MONOTONIC_TIMESTAMP", 64); !ok {
		return zero, false
	}
	if row.pid, ok = number("_PID", 22); !ok {
		return zero, false
	}
	if row.pid == 1 {
		// PID 1's own unit is init.scope. UNIT names the service
		// whose transition it reports.
		if field("UNIT") != nodeUnitName || fields["_SYSTEMD_UNIT"] != nil && field("_SYSTEMD_UNIT") != "init.scope" ||
			fields["INVOCATION_ID"] != nil && !upgradeID.MatchString(field("INVOCATION_ID")) {
			return zero, false
		}
		row.badJob = fields["JOB_TYPE"] != nil && field("JOB_TYPE") != "start" ||
			fields["JOB_RESULT"] != nil && field("JOB_RESULT") != "done"
		row.invocation = field("INVOCATION_ID")
	} else {
		if field("_SYSTEMD_UNIT") != nodeUnitName || fields["UNIT"] != nil ||
			fields["INVOCATION_ID"] != nil || fields["JOB_TYPE"] != nil || fields["JOB_RESULT"] != nil {
			return zero, false
		}
		row.invocation = field("_SYSTEMD_INVOCATION_ID")
	}
	return row, true
}

func (r nodeJournalRow) failed() bool {
	if r.badJob {
		return true
	}
	switch r.messageID {
	case idleexit.MessageSuccess, idleexit.MessageStopping, idleexit.MessageStopped,
		idleexit.MessageFailureResult, idleexit.MessageProcessExit, idleexit.MessageRestartPlanned:
		return true
	}
	msg := strings.ToLower(r.message)
	for _, marker := range []string{
		"node agent failed", "node revoked by control plane", "revocation detail:", "panic:", "fatal error:",
		"main process exited", "failed with result", "scheduled restart job", "start request repeated too quickly",
		"failed to start", "stopping shapebox", "stopped shapebox", "deactivated successfully", "oom killer", "oom-kill",
		"suppressed ", "dropped ", "missed ", "truncated ", "journal has been rotated",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// The caller checks the window, command status, anchor bytes and process
// continuity. Seeing node output is necessary but cannot establish full
// journal delivery or acceptance of a heartbeat by the control plane.
func (w nodeJournalWindow) verify(raw []byte) error {
	return w.verifyWindow(raw, false)
}

// Only for a verified legacy source without startup acknowledgements.
// Route 2 requires deferred heartbeats from this invocation at least
// twenty seconds apart. Keep scanning after the pair for later failures.
func (w nodeJournalWindow) verifyLegacy(raw []byte) error {
	return w.verifyWindow(raw, true)
}

func (w nodeJournalWindow) verifyWindow(raw []byte, legacy bool) error {
	if !w.valid() || len(raw) == 0 || len(raw) > nodeJournalMaxBytes || raw[len(raw)-1] != '\n' ||
		bytes.Count(raw, []byte{'\n'}) > nodeJournalMaxRows {
		return ErrRecoveryRequired
	}
	first, rest, _ := bytes.Cut(raw, []byte{'\n'})
	cursor, err := nodeJournalAnchor(raw[:len(first)+1], w.bootID, w.from)
	if err != nil || cursor != w.cursor || len(rest) == 0 {
		return ErrRecoveryRequired
	}
	seen := map[string]bool{cursor: true}
	boot := strings.ReplaceAll(w.bootID, "-", "")
	last := w.from
	observed, started := false, false
	var firstDeferred, lastDeferred uint64
	for line := range bytes.SplitSeq(rest[:len(rest)-1], []byte{'\n'}) {
		row, ok := parseNodeJournalRow(line, boot)
		if !ok || seen[row.cursor] || row.usec < last || row.usec > w.until || row.failed() {
			return ErrRecoveryRequired
		}
		seen[row.cursor] = true
		last = row.usec
		if row.pid == 1 {
			// A manual restart can reset NRestarts. A second start is
			// inconsistent even when PID 1 omits the invocation ID.
			if row.messageID == idleexit.MessageStarted || strings.HasPrefix(row.message, "Started ") {
				if started {
					return ErrRecoveryRequired
				}
				started = true
			}
			if row.invocation != "" && row.invocation != w.invocation {
				return ErrRecoveryRequired
			}
			continue
		}
		if row.pid != uint64(w.pid) || row.invocation != w.invocation || row.usec < w.started {
			return ErrRecoveryRequired
		}
		observed = true
		if legacy && row.message == "Heartbeat accepted; qualification unavailable or awaiting recovery; continuing lifecycle reconciliation" {
			if firstDeferred == 0 {
				firstDeferred = row.usec
			}
			lastDeferred = row.usec
		}
	}
	if !observed || legacy && lastDeferred-firstDeferred < 20_000_000 {
		return ErrRecoveryRequired
	}
	return nil
}
