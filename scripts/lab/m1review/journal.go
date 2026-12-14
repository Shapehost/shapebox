package m1review

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

const (
	maxJournalBytes   = 16 << 20
	maxJournalLine    = 64 << 10
	maxJournalEntries = 20000
	nodeJournalUnit   = "shapebox-node.service"
	helperJournalUnit = "shapebox-helper.service"
)

var errJournal = errors.New("incomplete or inconsistent systemd journal")

// ParseJournal counts R4 events in the inclusive CLOCK_MONOTONIC interval
// [from, until]. Supply unmodified stdout from journalctl -b -u shapebox-node.service
// -u shapebox-helper.service -o json --no-pager -q. BootID is the canonical
// hyphenated UUID from the approved snapshot. All supplied entries are checked,
// including entries outside the interval. Require at least one in-window read.
//
// Complete means the supplied stream parsed successfully. Journal timestamps
// have microsecond precision. A parser cannot establish retention, successful
// delivery, omitted whole records, or coverage of either endpoint. The caller
// must establish these independently and preserve command status and timing.
// Never return raw journal fields or decoder errors.
func ParseJournal(raw []byte, rc int, bootID string, from, until time.Duration) (Journal, error) {
	return parseJournal(raw, rc, bootID, from, until, nil)
}

// ParseProcessJournal binds the node's revocation lines and PID 1's exit
// reports to the exit snapshot from ReviewHistory. The watched process can
// predate the first poll. Keep the full polling interval for every counter,
// including heartbeats and failures after exit. Journal timestamps describe
// receipt, so delayed delivery can make this conservative check inconclusive.
func ParseProcessJournal(raw []byte, rc int, bootID string, from, until time.Duration, process NodeSnapshot) (Journal, error) {
	if process.ExecPID <= 1 || process.ExecPID >= 1<<22 || process.StartedAt <= 0 ||
		process.ExitedAt < process.StartedAt || process.ExitedAt > until {
		return Journal{}, errJournal
	}
	return parseJournal(raw, rc, bootID, from, until, &process)
}

func parseJournal(raw []byte, rc int, bootID string, from, until time.Duration, process *NodeSnapshot) (Journal, error) {
	if rc != 0 || !fsidentity.ValidUUID(bootID) || from <= 0 || until <= from ||
		len(raw) == 0 || len(raw) > maxJournalBytes || raw[len(raw)-1] != '\n' ||
		bytes.Count(raw, []byte{'\n'}) > maxJournalEntries {
		return Journal{}, errJournal
	}
	boot := strings.ReplaceAll(bootID, "-", "")
	var result Journal
	var last uint64
	for line := range bytes.SplitSeq(raw[:len(raw)-1], []byte{'\n'}) {
		// journalctl renders oversized fields as null, non-text and repeated
		// fields as arrays. Reject all of these and duplicate JSON names.
		var fields map[string]*string
		if len(line) > maxJournalLine || jsonv2.Unmarshal(line, &fields) != nil {
			return Journal{}, errJournal
		}
		for _, value := range fields {
			if value == nil {
				return Journal{}, errJournal
			}
		}
		field := func(name string) string {
			if v := fields[name]; v != nil {
				return *v
			}
			return ""
		}
		stamp := field("__MONOTONIC_TIMESTAMP")
		usec, err := strconv.ParseUint(stamp, 10, 64)
		if err != nil || usec == 0 || usec < last || usec > math.MaxInt64/uint64(time.Microsecond) ||
			strconv.FormatUint(usec, 10) != stamp || field("_BOOT_ID") != boot {
			return Journal{}, errJournal
		}
		last = usec
		at := time.Duration(usec) * time.Microsecond
		message := field("MESSAGE")
		if message == "" || strings.ContainsAny(message, "\x00\r\n") || fields["_LINE_BREAK"] != nil {
			return Journal{}, errJournal
		}
		unit := field("_SYSTEMD_UNIT")
		pid := field("_PID")
		if fields["_PID"] != nil {
			n, err := strconv.ParseUint(pid, 10, 22)
			if err != nil || n == 0 || strconv.FormatUint(n, 10) != pid {
				return Journal{}, errJournal
			}
		}
		manager := pid == "1"
		if manager {
			// PID 1 logs about the subject UNIT from init.scope.
			if fields["_SYSTEMD_UNIT"] != nil && unit != "init.scope" {
				return Journal{}, errJournal
			}
			unit = field("UNIT")
		} else if fields["UNIT"] != nil {
			return Journal{}, errJournal
		}
		if unit != nodeJournalUnit && unit != helperJournalUnit {
			return Journal{}, errJournal
		}
		if at >= from && at <= until {
			if !result.countMessage(message, unit, pid, at, process) {
				return Journal{}, errJournal
			}
			result.Complete = true
		}
	}
	if !result.Complete {
		return Journal{}, errJournal
	}
	return result, nil
}

// Match the decision counters in m1f-revoked.sh CLASSES. Detail and
// deactivation lines are informational. Only the node can attest revocation
// and only PID 1 can report its main process exit.
func (j *Journal) countMessage(message, unit, pid string, at time.Duration, process *NodeSnapshot) bool {
	manager := pid == "1"
	if message == nodeclient.RevokedMessage {
		if manager || unit != nodeJournalUnit {
			return false
		}
		if process != nil && (pid != strconv.Itoa(process.ExecPID) || at < process.StartedAt || at > process.ExitedAt) {
			return false
		}
		j.Revoked++
	}
	if strings.HasPrefix(message, "node agent failed: ") {
		j.Failures++
	}
	if strings.HasPrefix(message, "Heartbeat accepted") {
		j.Heartbeats++
	}
	if strings.Contains(message, "Main process exited, code=") {
		if !manager || unit != nodeJournalUnit || !strings.HasPrefix(message, unit+": Main process exited, code=") {
			return false
		}
		if process != nil && at < process.ExitedAt {
			return false
		}
		j.Exits++
		if strings.HasPrefix(message, unit+": Main process exited, code=exited, status=77/") {
			j.Exit77++
		}
	}
	if strings.Contains(message, "Scheduled restart job, restart counter is at ") {
		j.RestartCounter++
	}
	if strings.Contains(message, "Start request repeated too quickly") {
		j.StartLimit++
	}
	return true
}
