// Command m1-revocation-capture records R4 node service history.
// "start PID" watches an externally triggered start. Neither mode controls
// the service. Retain stdout even on failure, but require exit zero for review.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/scripts/lab/m1review"
	"golang.org/x/sys/unix"
)

const (
	watchInterval = 200 * time.Millisecond
	interval      = 250 * time.Millisecond
	settle        = 30 * time.Second
	maxReads      = 4000
)

func monotonic() time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}

func showCommand(ctx context.Context) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--all", "--no-pager",
		"--property="+m1review.ShowProperties, "shapebox-node.service")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	return cmd
}

func show() m1review.ShowRead {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cmd := showCommand(ctx)
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	read := m1review.ShowRead{At: monotonic()}
	if err != nil {
		read.RC = -1
		if status, ok := err.(*exec.ExitError); ok {
			read.RC = status.ExitCode()
		}
	} else {
		read.Raw = out.String()
	}
	return read
}

// Keep the entire sequence, including unreadable observations. Only parsed
// systemd fields can appear in the evidence. Never report command errors,
// stderr or unrecognized output. ReviewHistory decides the evidence verdict.
func poll(watch bool, priorPID int, read func() m1review.ShowRead, sleep func(time.Duration)) ([]m1review.ShowRead, bool) {
	limit := m1review.ExitObservationLimit(watch)
	var reads []m1review.ShowRead
	var exitAt time.Duration
	pid := priorPID
	for len(reads) < maxReads {
		r := read()
		s, err := m1review.ParseNodeShow(r.Raw, r.RC, r.At)
		if err != nil {
			r.Raw = ""
		}
		reads = append(reads, r)
		if r.At <= 0 || (len(reads) > 1 && r.At <= reads[len(reads)-2].At) {
			break
		}
		if len(reads) == 1 {
			if err != nil || s.Restarts != 0 || watch != (s.Active == "active") {
				break
			}
			if watch {
				pid = s.ExecPID
			} else if s.ExecPID != 0 && s.ExecPID != priorPID {
				break
			}
		}
		if exitAt == 0 {
			elapsed := r.At - reads[0].At
			if elapsed > limit {
				break
			}
			if err == nil && s.Active != "active" && s.ExecPID > 1 &&
				((watch && s.ExecPID == pid) || (!watch && s.ExecPID != priorPID)) {
				exitAt = r.At
			} else if elapsed == limit {
				break
			}
		} else if r.At-exitAt >= settle {
			_, _, err := m1review.ReviewHistory(reads, watch, priorPID)
			return reads, err == nil
		}
		// Watch verdicts require a completed read within 250 ms of exit.
		// Leave room for systemctl and scheduling before the first exit.
		if watch && exitAt == 0 {
			sleep(watchInterval)
		} else {
			sleep(interval)
		}
	}
	return reads, false
}

func bootID() string {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return string(raw)
}

func run(args []string, out io.Writer, boot func() string, read func() m1review.ShowRead, sleep func(time.Duration)) bool {
	watch := len(args) == 1 && args[0] == "watch"
	var priorPID int
	if !watch {
		if len(args) != 2 || args[0] != "start" {
			return false
		}
		pid, err := strconv.Atoi(args[1])
		if err != nil || pid <= 1 || pid >= 1<<22 || strconv.Itoa(pid) != args[1] {
			return false
		}
		priorPID = pid
	}
	before := boot()
	id, newline := strings.CutSuffix(before, "\n")
	if !newline || !fsidentity.ValidUUID(id) {
		return false
	}
	reads, ok := poll(watch, priorPID, read, sleep)
	if boot() != before {
		// Preserve the attempts but prevent reuse of this unbound history.
		id, ok = "", false
	}
	return json.NewEncoder(out).Encode(m1review.PollStream{BootID: id, Reads: reads}) == nil && ok
}

func main() {
	if !run(os.Args[1:], os.Stdout, bootID, show, time.Sleep) {
		fmt.Fprintln(os.Stderr, "R4 observation incomplete")
		os.Exit(1)
	}
}
