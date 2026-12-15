package m1review

import (
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

// ShowRead preserves one complete systemctl show attempt. At is CLOCK_MONOTONIC
// at completion, including for unsuccessful attempts.
type ShowRead struct {
	Raw string
	RC  int
	At  time.Duration
}

var errHistory = errors.New("incomplete or inconsistent revocation history")

func revokedExit(s NodeSnapshot) bool {
	return s.ExecPID > 1 && s.Active == "inactive" && s.Code == 1 && s.Status == nodeclient.RevokedExitStatus && s.Result == "success"
}

// A retained exit must not change. Once systemd collects the unit,
// an old populated record cannot reappear.
func stillDown(previous, current NodeSnapshot) bool {
	if !current.down(previous.ExecPID) {
		return false
	}
	previous.At = current.At
	return current.ExecPID == 0 || current == previous
}

// ExitObservationLimit bounds the first observed exit from the first
// completed poll. Settlement starts after that observation.
func ExitObservationLimit(watch bool) time.Duration {
	if watch {
		return 600 * time.Second
	}
	return 90 * time.Second
}

// ReviewHistory checks every node poll, including the final settlement read.
// A watch begins running. A one-shot start includes all down samples
// before the attempt, then polls the new process. Journal and marker evidence
// must be supplied separately before Review or ReviewWithRecovery.
func ReviewHistory(reads []ShowRead, watch bool, priorPID int) (Exit, NodeSnapshot, error) {
	if len(reads) == 0 || len(reads) > 4000 || (watch && priorPID != 0) || (!watch && (priorPID <= 1 || priorPID >= 1<<22)) {
		return Exit{}, NodeSnapshot{}, errHistory
	}
	var process, exit, previous NodeSnapshot
	var settle []Sample

	for i, read := range reads {
		s, err := ParseNodeShow(read.Raw, read.RC, read.At)
		if err != nil || s.Restarts != 0 || s.At <= previous.At || (i > 0 && s.At-previous.At > time.Second) {
			return Exit{}, NodeSnapshot{}, errHistory
		}
		last := previous
		previous = s
		if i == 0 {
			if !watch {
				if !s.down(priorPID) || (s.ExecPID != 0 && !revokedExit(s)) {
					return Exit{}, NodeSnapshot{}, errHistory
				}
				continue
			}
			if s.Active != "active" {
				return Exit{}, NodeSnapshot{}, errHistory
			}
		}
		if exit.Complete {
			if !stillDown(last, s) {
				return Exit{}, NodeSnapshot{}, errHistory
			}
			settle = append(settle, s.Sample)
			continue
		}
		if !process.Complete {
			if !watch && (s.ExecPID == 0 || s.ExecPID == priorPID) {
				if !stillDown(last, s) {
					return Exit{}, NodeSnapshot{}, errHistory
				}
				continue
			}
			if s.StartedAt < last.At {
				return Exit{}, NodeSnapshot{}, errHistory
			}
			process = s
		}
		if s.ExecPID != process.ExecPID || s.StartedAt != process.StartedAt {
			return Exit{}, NodeSnapshot{}, errHistory
		}
		if s.Active == "active" {
			continue
		}
		// The nominal poll interval alone does not establish capture latency.
		// Compare completion to systemd's exit time on the same boot clock.
		if !revokedExit(s) || s.ExitedAt < last.At || s.At-reads[0].At > ExitObservationLimit(watch) ||
			(watch && s.At-s.ExitedAt > 250*time.Millisecond) ||
			(!watch && s.ExitedAt-s.StartedAt > 10*time.Second) {
			return Exit{}, NodeSnapshot{}, errHistory
		}
		exit = s
	}
	if !exit.Complete || previous.At-exit.At < 30*time.Second {
		return Exit{}, NodeSnapshot{}, errHistory
	}
	return Exit{Sample: exit.Sample, Code: exit.Code, Status: exit.Status, Result: exit.Result, Settle: settle}, exit, nil
}
