package m1review

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

// ShowProperties is the complete property selection for one systemctl show
// --all read. Retain the unit ID even when only one unit was requested.
const ShowProperties = "Id,LoadState,ActiveState,SubState,Result,MainPID,ExecMainPID,ExecMainCode,ExecMainStatus,NRestarts,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic"

// NodeSnapshot preserves the process interval separately from the time of
// the read. A collected unit has no interval and cannot prove an exit.
type NodeSnapshot struct {
	Sample
	Code, Status        int
	Result              string
	StartedAt, ExitedAt time.Duration
}

var errShow = errors.New("incomplete or inconsistent systemd observation")

// ParseNodeShow takes unmodified stdout, the command return code and the
// CLOCK_MONOTONIC reading at completion. Retain a failed read as incomplete.
func ParseNodeShow(raw string, rc int, at time.Duration) (NodeSnapshot, error) {
	return parseShow(raw, rc, at, "shapebox-node.service")
}

// HelperRunning accepts only a successful read of the running helper.
// Never use the helper's properties as a node sample.
func HelperRunning(raw string, rc int, at time.Duration) bool {
	s, err := parseShow(raw, rc, at, "shapebox-helper.service")
	return err == nil && s.Active == "active" && s.Restarts == 0
}

func parseShow(raw string, rc int, at time.Duration, unit string) (NodeSnapshot, error) {
	bad := NodeSnapshot{Sample: Sample{At: at}}
	if rc != 0 || at <= 0 || len(raw) > 1024 || !strings.HasSuffix(raw, "\n") {
		return bad, errShow
	}
	fields := make(map[string]string)
	for line := range strings.SplitSeq(raw[:len(raw)-1], "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || v == "" || fields[k] != "" {
			return bad, errShow
		}
		fields[k] = v
	}
	if len(fields) != strings.Count(ShowProperties, ",")+1 || fields["Id"] != unit || fields["LoadState"] != "loaded" {
		return bad, errShow
	}
	valid := true
	number := func(key string, max uint64) uint64 {
		v, err := strconv.ParseUint(fields[key], 10, 64)
		if err != nil || v > max || strconv.FormatUint(v, 10) != fields[key] {
			valid = false
			return 0
		}
		return v
	}
	// The Linux amd64 PID allocator wraps before pid_max, whose upper
	// bound is 2^22. The offline review host may have different limits.
	const maxPID = (1 << 22) - 1
	limit := uint64(at.Microseconds())
	s := NodeSnapshot{
		Sample: Sample{
			At: at, Active: fields["ActiveState"], Sub: fields["SubState"],
			MainPID:  int(number("MainPID", maxPID)),
			ExecPID:  int(number("ExecMainPID", maxPID)),
			Restarts: int(number("NRestarts", min(math.MaxUint32, math.MaxInt))),
		},
		Code: int(number("ExecMainCode", 3)), Status: int(number("ExecMainStatus", 255)), Result: fields["Result"],
		StartedAt: time.Duration(number("ExecMainStartTimestampMonotonic", limit)) * time.Microsecond,
		ExitedAt:  time.Duration(number("ExecMainExitTimestampMonotonic", limit)) * time.Microsecond,
	}
	if !valid || s.MainPID == 1 || s.ExecPID == 1 {
		return bad, errShow
	}
	// For CLD_KILLED and CLD_DUMPED, status is a signal number on
	// Linux amd64. Only CLD_EXITED carries the full 8-bit exit status.
	if s.Code >= 2 && (s.Status < 1 || s.Status > 64) {
		return bad, errShow
	}
	switch {
	case s.Active == "active" && s.Sub == "running":
		if s.Result != "success" || s.MainPID == 0 || s.ExecPID != s.MainPID || s.StartedAt == 0 ||
			s.ExitedAt != 0 || s.Code != 0 || s.Status != 0 {
			return bad, errShow
		}
	case s.Active == "inactive" && s.Sub == "dead":
		if s.Result != "success" {
			return bad, errShow
		}
	case s.Active == "failed" && s.Sub == "failed":
		switch s.Result {
		case "resources", "protocol", "timeout", "exit-code", "signal", "core-dump", "watchdog", "oom-kill":
		default:
			return bad, errShow
		}
	default:
		return bad, errShow
	}
	if s.Active != "active" {
		collected := s.ExecPID == 0 && s.StartedAt == 0 && s.ExitedAt == 0 && s.Code == 0 && s.Status == 0
		exited := s.ExecPID > 1 && s.StartedAt > 0 && s.ExitedAt >= s.StartedAt && s.Code > 0
		if s.MainPID != 0 || !(collected || exited) {
			return bad, errShow
		}
	}
	s.Complete = true
	return s, nil
}
