// Package idleexit decides whether an unrelated systemd service that was
// running when a teardown planned, and is inactive at its finish, stopped by
// itself cleanly (an on-demand daemon's idle exit, such as fwupd.service)
// rather than failing, being killed or being stopped by a job.
//
// The teardowns (m3teardown r2-r4 and d03teardown) never act on such a unit:
// their Systemctl refuses every unit outside the installation's own. So a
// plan-time service that is gone at finish is either the daemon's own idle
// exit, which is not a teardown side effect, or something to stop for. The
// decision needs positive evidence of a clean self-exit from both of what
// systemd keeps:
//
//   - the unit's properties now (Props): loaded, inactive/dead, Result
//     success, no job queued, an on-demand unit (Type=dbus or triggered by a
//     timer, socket or path unit) and, while systemd still holds the main
//     process's exit status, a normal exit with status 0 (a signal death,
//     the SIGTERM of a stop included, refuses);
//   - systemd's own journal records for the unit this boot (Record): the
//     last "Started" of the unit (a completed start job), then only "Deactivated successfully" and
//     "Consumed" records of that same invocation, at least one "Deactivated
//     successfully", and no job record (a stop or restart job logs
//     "Stopping"/"Stopped" with JOB_TYPE). Any other record after the start
//     (a failure result, a process-exit notice, a restart, an OOM kill, an
//     unknown or id-less message) refuses.
//
// The journal is needed because an inactive unit nothing references is
// garbage-collected and reloaded by `systemctl show`, which then holds no
// exec status (ExecMainStartTimestampMonotonic=0).
//
// Residuals (findings register, LAB-56): a signal sent outside a job (kill,
// systemctl kill) to a daemon that exits 0 on it is indistinguishable from
// its idle exit, whether or not systemd still holds the exit status; once
// the unit is collected, so is a plain SIGTERM death (systemd counts it as
// success and logs its exit only at debug level). Only the last run is
// checked: a stop of the plan-time run followed by a new activation that
// exits idle before finish is accepted. The teardowns themselves run no job
// on such a unit and signal none of its processes.
package idleexit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Properties are the `systemctl show` properties Props parses.
var Properties = []string{"LoadState", "ActiveState", "SubState", "Result", "Type", "TriggeredBy", "Job", "ExecMainCode", "ExecMainStatus", "ExecMainStartTimestampMonotonic", "ExecMainExitTimestampMonotonic"}

// systemd's catalog message ids (sd-messages.h).
const (
	MessageStarted        = "39f53479d3a045ac8e11786248231fbf" // SD_MESSAGE_UNIT_STARTED
	MessageSuccess        = "7ad2d189f7e94e70a38c781354912448" // SD_MESSAGE_UNIT_SUCCESS: "Deactivated successfully."
	MessageResources      = "ae8f7b866b0347b9af31fe1c80b127c0" // SD_MESSAGE_UNIT_RESOURCES: "Consumed ..."
	MessageStopping       = "de5b426a63be47a7b6ac3eaac82e2f6f" // SD_MESSAGE_UNIT_STOPPING
	MessageStopped        = "9d1aaa27d60140bd96365438aad20286" // SD_MESSAGE_UNIT_STOPPED
	MessageFailureResult  = "d9b373ed55a64feb8242e02dbe79a49c" // SD_MESSAGE_UNIT_FAILURE_RESULT
	MessageProcessExit    = "98e322203f7a4ed290d09fe03c09fe15" // SD_MESSAGE_UNIT_PROCESS_EXIT
	MessageRestartPlanned = "5eb03494b6584870a536b337290809b3" // SD_MESSAGE_UNIT_RESTART_SCHEDULED
)

// cldExited is ExecMainCode for a normal exit (CLD_EXITED); CLD_KILLED (2)
// and CLD_DUMPED (3) are signal deaths.
const cldExited = 1

var unitName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.@\\-]{0,240}\.service$`)

// ValidName reports whether name is a plain service unit name (as
// `systemctl list-units` prints it) that is safe to pass as an argument.
func ValidName(name string) bool { return unitName.MatchString(name) }

// ShowArgs and JournalArgs are the bounded, read-only queries a host runs
// (/usr/bin/systemctl and /usr/bin/journalctl) for one service. JournalArgs
// selects only PID 1's records about the unit in the current boot; _PID is
// a trusted field journald sets itself.
func ShowArgs(name string) []string {
	return []string{"show", name, "--no-pager", "--property=" + strings.Join(Properties, ",")}
}

func JournalArgs(name string) []string {
	return []string{"--no-pager", "--quiet", "--boot=0", "--output=json", "--output-fields=MESSAGE_ID,JOB_TYPE,JOB_RESULT,INVOCATION_ID", "_PID=1", "UNIT=" + name}
}

// Props is the parsed `systemctl show` of the service.
type Props struct {
	LoadState, ActiveState, SubState, Result, Type, Job string
	TriggeredBy                                         []string
	ExecMainCode, ExecMainStatus                        int
	ExecMainStart, ExecMainExit                         uint64
}

// ParseShow parses bounded `systemctl show --property=...` output. Every
// property must be present once, except TriggeredBy (systemctl omits an
// empty list).
func ParseShow(b []byte) (Props, error) {
	var p Props
	m := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return p, errors.New("invalid unit state")
		}
		if _, dup := m[k]; dup {
			return p, errors.New("duplicate unit state")
		}
		m[k] = v
	}
	for _, k := range Properties {
		if _, ok := m[k]; !ok && k != "TriggeredBy" {
			return p, fmt.Errorf("incomplete unit state: %s", k)
		}
	}
	var err error
	if p.ExecMainCode, err = strconv.Atoi(m["ExecMainCode"]); err != nil {
		return p, errors.New("invalid ExecMainCode")
	}
	if p.ExecMainStatus, err = strconv.Atoi(m["ExecMainStatus"]); err != nil {
		return p, errors.New("invalid ExecMainStatus")
	}
	if p.ExecMainStart, err = strconv.ParseUint(m["ExecMainStartTimestampMonotonic"], 10, 64); err != nil {
		return p, errors.New("invalid ExecMainStartTimestampMonotonic")
	}
	if p.ExecMainExit, err = strconv.ParseUint(m["ExecMainExitTimestampMonotonic"], 10, 64); err != nil {
		return p, errors.New("invalid ExecMainExitTimestampMonotonic")
	}
	p.LoadState, p.ActiveState, p.SubState, p.Result, p.Type, p.Job = m["LoadState"], m["ActiveState"], m["SubState"], m["Result"], m["Type"], m["Job"]
	p.TriggeredBy = strings.Fields(m["TriggeredBy"])
	return p, nil
}

// Record is one of PID 1's journal records about the unit.
type Record struct {
	MessageID    string `json:"message_id"`
	JobType      string `json:"job_type,omitempty"`
	JobResult    string `json:"job_result,omitempty"`
	InvocationID string `json:"invocation_id,omitempty"`
}

// maxRecords bounds the records one boot may hold for the unit (an hourly
// on-demand daemon logs about four per run).
const maxRecords = 20000

// ParseJournal parses `journalctl --output=json` lines (JournalArgs). A field
// journald stores as non-text (a JSON array) refuses.
func ParseJournal(b []byte) ([]Record, error) {
	var out []Record
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(line, &raw); err != nil {
			return nil, errors.New("invalid journal record")
		}
		var r Record
		for k, dst := range map[string]*string{"MESSAGE_ID": &r.MessageID, "JOB_TYPE": &r.JobType, "JOB_RESULT": &r.JobResult, "INVOCATION_ID": &r.InvocationID} {
			v, ok := raw[k]
			if !ok {
				continue
			}
			if err := json.Unmarshal(v, dst); err != nil {
				return nil, fmt.Errorf("journal field %s is not text", k)
			}
		}
		if len(out) == maxRecords {
			return nil, errors.New("journal records exceed bound")
		}
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Observation is what a host reads for one service.
type Observation struct {
	Props   Props
	Journal []Record
}

// Runner runs one bounded read-only command (a host's own runner).
type Runner func(bin string, args ...string) ([]byte, error)

// Observe reads the service's properties and journal records with run.
func Observe(name string, run Runner) (Observation, error) {
	var o Observation
	if !ValidName(name) {
		return o, errors.New("invalid service name")
	}
	b, err := run("/usr/bin/systemctl", ShowArgs(name)...)
	if err != nil {
		return o, err
	}
	if o.Props, err = ParseShow(b); err != nil {
		return o, err
	}
	if b, err = run("/usr/bin/journalctl", JournalArgs(name)...); err != nil {
		return o, err
	}
	o.Journal, err = ParseJournal(b)
	return o, err
}

// Verdict returns nil only when the observation proves the service exited
// by itself cleanly after its last start this boot; otherwise the reason.
func Verdict(o Observation) error {
	p := o.Props
	if p.LoadState != "loaded" {
		return fmt.Errorf("unit load state %q", p.LoadState)
	}
	if p.ActiveState != "inactive" || p.SubState != "dead" {
		return fmt.Errorf("unit state %s/%s, not inactive/dead", p.ActiveState, p.SubState)
	}
	if p.Result != "success" {
		return fmt.Errorf("unit result %q", p.Result)
	}
	if p.Job != "" {
		return fmt.Errorf("unit has job %s queued", p.Job)
	}
	if p.Type != "dbus" && len(p.TriggeredBy) == 0 {
		return fmt.Errorf("unit is Type=%s with no trigger, not an on-demand service", p.Type)
	}
	if p.ExecMainStart != 0 {
		// systemd still holds the last run's exit status.
		if p.ExecMainExit == 0 || p.ExecMainCode != cldExited || p.ExecMainStatus != 0 {
			return fmt.Errorf("main process did not exit normally with status 0 (code %d, status %d)", p.ExecMainCode, p.ExecMainStatus)
		}
	}
	last := -1
	for i, r := range o.Journal {
		if r.MessageID == MessageStarted {
			last = i
		}
	}
	if last < 0 {
		return errors.New("no start of the unit in this boot's journal")
	}
	start := o.Journal[last]
	if start.JobType != "start" || start.JobResult != "done" || start.InvocationID == "" {
		return errors.New("the unit's last start record is not a completed start job with an invocation id")
	}
	success := false
	for _, r := range o.Journal[last+1:] {
		if r.JobType != "" {
			return fmt.Errorf("a %s job ran on the unit after its last start", r.JobType)
		}
		if r.InvocationID != start.InvocationID {
			return errors.New("a record after the unit's last start names another invocation")
		}
		switch r.MessageID {
		case MessageSuccess:
			success = true
		case MessageResources:
		default:
			return fmt.Errorf("journal record %q after the unit's last start", r.MessageID)
		}
	}
	if !success {
		return errors.New("no clean deactivation of the unit's last start in this boot's journal")
	}
	return nil
}

// Stopped checks the plan's running services against the services running
// now. A service that is not running now is accepted when ours reports it
// as the teardown's own (it was stopped by the teardown) or when observe
// shows it exited by itself cleanly (Verdict); those of the second kind are
// returned, in plan order. Any other stopped service refuses.
func Stopped(before, now []string, ours func(string) bool, observe func(string) (Observation, error)) ([]string, error) {
	have := map[string]bool{}
	for _, s := range now {
		have[s] = true
	}
	idle := []string{}
	for _, s := range before {
		if ours(s) || have[s] {
			continue
		}
		o, err := observe(s)
		if err == nil {
			err = Verdict(o)
		}
		if err != nil {
			return nil, fmt.Errorf("unrelated running service stopped: %s (not a clean idle exit: %v)", s, err)
		}
		idle = append(idle, s)
	}
	return idle, nil
}
