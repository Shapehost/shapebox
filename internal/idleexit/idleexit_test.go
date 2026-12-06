package idleexit

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const inv = "e85b5c2f29a54e8695d09a6502a75d00"

// fwupd is lab02's fwupd.service after its idle exit (M5 W6, LAB-56): a
// Type=dbus unit, collected and reloaded (no exec status), whose journal
// shows a timer-started run that deactivated successfully.
func fwupd() Observation {
	return Observation{
		Props: Props{LoadState: "loaded", ActiveState: "inactive", SubState: "dead", Result: "success", Type: "dbus"},
		Journal: []Record{
			{MessageID: MessageStarted, JobType: "start", JobResult: "done", InvocationID: "11a2cf8890164ada860f072be4ec5ac4"},
			{MessageID: MessageSuccess, InvocationID: "11a2cf8890164ada860f072be4ec5ac4"},
			{MessageID: "7d4958e842da4a758f6c1cdc7b36dcc5", JobType: "start", InvocationID: inv}, // Starting
			{MessageID: MessageStarted, JobType: "start", JobResult: "done", InvocationID: inv},
			{MessageID: MessageSuccess, InvocationID: inv},
			{MessageID: MessageResources, InvocationID: inv},
		},
	}
}

func TestVerdictAcceptsCleanIdleExit(t *testing.T) {
	if err := Verdict(fwupd()); err != nil {
		t.Fatal(err)
	}
	// Still loaded, with the exit status of a clean exit.
	o := fwupd()
	o.Props.ExecMainStart, o.Props.ExecMainExit, o.Props.ExecMainCode = 100, 200, cldExited
	if err := Verdict(o); err != nil {
		t.Fatal(err)
	}
	// Timer-, socket- or path-triggered, not Type=dbus.
	o = fwupd()
	o.Props.Type, o.Props.TriggeredBy = "simple", []string{"foo.timer"}
	if err := Verdict(o); err != nil {
		t.Fatal(err)
	}
	// "Consumed" may be absent (no accounting) or precede the success line.
	o = fwupd()
	o.Journal = o.Journal[:5]
	if err := Verdict(o); err != nil {
		t.Fatal(err)
	}
	o = fwupd()
	o.Journal[4], o.Journal[5] = o.Journal[5], o.Journal[4]
	if err := Verdict(o); err != nil {
		t.Fatal(err)
	}
}

func TestVerdictRefusals(t *testing.T) {
	stop := func(o *Observation) {
		o.Journal = append(o.Journal[:4],
			Record{MessageID: MessageStopping, JobType: "stop", InvocationID: inv},
			Record{MessageID: MessageSuccess, InvocationID: inv},
			Record{MessageID: MessageStopped, JobType: "stop", JobResult: "done", InvocationID: inv})
	}
	cases := map[string]func(*Observation){
		"not loaded":   func(o *Observation) { o.Props.LoadState = "not-found" },
		"still active": func(o *Observation) { o.Props.ActiveState, o.Props.SubState = "active", "running" },
		"deactivating": func(o *Observation) { o.Props.ActiveState, o.Props.SubState = "deactivating", "stop-sigterm" },
		"failed": func(o *Observation) {
			o.Props.ActiveState, o.Props.SubState, o.Props.Result = "failed", "failed", "exit-code"
		},
		"inactive but not dead": func(o *Observation) { o.Props.SubState = "exited" },
		"result signal":         func(o *Observation) { o.Props.Result = "signal" },
		"result oom":            func(o *Observation) { o.Props.Result = "oom-kill" },
		"job queued":            func(o *Observation) { o.Props.Job = "4711" },
		"not on demand":         func(o *Observation) { o.Props.Type = "simple" },
		"exit by signal": func(o *Observation) {
			o.Props.ExecMainStart, o.Props.ExecMainExit, o.Props.ExecMainCode, o.Props.ExecMainStatus = 1, 2, 2, 15
		},
		"exit status nonzero": func(o *Observation) {
			o.Props.ExecMainStart, o.Props.ExecMainExit, o.Props.ExecMainCode, o.Props.ExecMainStatus = 1, 2, cldExited, 3
		},
		"exit code unrecorded": func(o *Observation) { o.Props.ExecMainStart, o.Props.ExecMainExit, o.Props.ExecMainCode = 1, 2, 0 },
		"exit time missing":    func(o *Observation) { o.Props.ExecMainStart, o.Props.ExecMainCode = 1, cldExited },
		"no start this boot":   func(o *Observation) { o.Journal = nil },
		"start without job":    func(o *Observation) { o.Journal[3].JobType = "" },
		"start job not done":   func(o *Observation) { o.Journal[3].JobResult = "dependency" },
		"start without id":     func(o *Observation) { o.Journal[3].InvocationID = "" },
		// No invocation id anywhere after the start: an id-less run is not
		// accepted just because its records agree with each other.
		"run without ids": func(o *Observation) {
			for i := 3; i < len(o.Journal); i++ {
				o.Journal[i].InvocationID = ""
			}
		},
		// Stop records refuse by their message id alone, even without the
		// JOB_TYPE field.
		"stop records without job type": func(o *Observation) {
			o.Journal = append(o.Journal[:4],
				Record{MessageID: MessageStopping, InvocationID: inv},
				Record{MessageID: MessageSuccess, InvocationID: inv},
				Record{MessageID: MessageStopped, InvocationID: inv})
		},
		"no deactivation":      func(o *Observation) { o.Journal = o.Journal[:4] },
		"only resources":       func(o *Observation) { o.Journal = append(o.Journal[:4], o.Journal[5]) },
		"stopped by a job":     stop,
		"failure result logged": func(o *Observation) {
			o.Journal = append(o.Journal, Record{MessageID: MessageFailureResult, InvocationID: inv})
		},
		"process exit logged": func(o *Observation) {
			o.Journal = append(o.Journal, Record{MessageID: MessageProcessExit, InvocationID: inv})
		},
		"restart scheduled": func(o *Observation) {
			o.Journal = append(o.Journal, Record{MessageID: MessageRestartPlanned, InvocationID: inv})
		},
		"record without id":       func(o *Observation) { o.Journal = append(o.Journal, Record{InvocationID: inv}) },
		"other invocation":        func(o *Observation) { o.Journal[4].InvocationID = "ffffffffffffffffffffffffffffffff" },
		"record id missing":       func(o *Observation) { o.Journal[5].InvocationID = "" },
		"job on success line":     func(o *Observation) { o.Journal[4].JobType = "restart" },
		"earlier start succeeded": func(o *Observation) { o.Journal = o.Journal[:4] }, // the clean exit of run 1 is not run 2's
	}
	for name, mutate := range cases {
		o := fwupd()
		mutate(&o)
		if err := Verdict(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseShow(t *testing.T) {
	out := "LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nType=dbus\nJob=\nExecMainCode=1\nExecMainStatus=0\nExecMainStartTimestampMonotonic=5\nExecMainExitTimestampMonotonic=9\nTriggeredBy=a.timer b.socket\n"
	p, err := ParseShow([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	want := Props{LoadState: "loaded", ActiveState: "inactive", SubState: "dead", Result: "success", Type: "dbus", TriggeredBy: []string{"a.timer", "b.socket"}, ExecMainCode: 1, ExecMainStart: 5, ExecMainExit: 9}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("%+v", p)
	}
	// systemctl omits an empty TriggeredBy.
	if p, err = ParseShow([]byte(strings.Replace(out, "TriggeredBy=a.timer b.socket\n", "", 1))); err != nil || len(p.TriggeredBy) != 0 {
		t.Fatal(p, err)
	}
	for name, bad := range map[string]string{
		"missing":   strings.Replace(out, "Result=success\n", "", 1),
		"no job":    strings.Replace(out, "Job=\n", "", 1),
		"duplicate": out + "Result=success\n",
		"no equals": out + "junk\n",
		"code":      strings.Replace(out, "ExecMainCode=1", "ExecMainCode=x", 1),
		"status":    strings.Replace(out, "ExecMainStatus=0", "ExecMainStatus=", 1),
		"start":     strings.Replace(out, "StartTimestampMonotonic=5", "StartTimestampMonotonic=-1", 1),
		"exit":      strings.Replace(out, "ExitTimestampMonotonic=9", "ExitTimestampMonotonic=n/a", 1),
	} {
		if _, err := ParseShow([]byte(bad)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestParseJournal(t *testing.T) {
	// The shape journalctl --output=json prints (with its own extra fields).
	out := `{"__CURSOR":"s=1","JOB_TYPE":"start","JOB_RESULT":"done","MESSAGE_ID":"39f53479d3a045ac8e11786248231fbf","INVOCATION_ID":"` + inv + `","_BOOT_ID":"b"}

{"MESSAGE_ID":"7ad2d189f7e94e70a38c781354912448","INVOCATION_ID":"` + inv + `"}
`
	rs, err := ParseJournal([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	want := []Record{{MessageID: MessageStarted, JobType: "start", JobResult: "done", InvocationID: inv}, {MessageID: MessageSuccess, InvocationID: inv}}
	if !reflect.DeepEqual(rs, want) {
		t.Fatalf("%+v", rs)
	}
	if rs, err = ParseJournal(nil); err != nil || rs != nil {
		t.Fatal(rs, err)
	}
	for name, bad := range map[string]string{
		"not json":   "-- No entries --\n",
		"binary":     `{"MESSAGE_ID":[1,2]}` + "\n",
		"non-string": `{"JOB_TYPE":7}` + "\n",
	} {
		if _, err := ParseJournal([]byte(bad)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := ParseJournal([]byte(strings.Repeat("{}\n", maxRecords+1))); err == nil {
		t.Fatal("unbounded journal accepted")
	}
}

func TestObserveQueriesAreBoundAndReadOnly(t *testing.T) {
	var calls []string
	show := "LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nType=dbus\nJob=\nExecMainCode=0\nExecMainStatus=0\nExecMainStartTimestampMonotonic=0\nExecMainExitTimestampMonotonic=0\n"
	run := func(bin string, args ...string) ([]byte, error) {
		calls = append(calls, bin+" "+strings.Join(args, " "))
		if bin == "/usr/bin/systemctl" {
			return []byte(show), nil
		}
		return []byte(`{"MESSAGE_ID":"39f53479d3a045ac8e11786248231fbf","JOB_TYPE":"start","JOB_RESULT":"done","INVOCATION_ID":"` + inv + `"}` + "\n" + `{"MESSAGE_ID":"7ad2d189f7e94e70a38c781354912448","INVOCATION_ID":"` + inv + `"}`), nil
	}
	o, err := Observe("fwupd.service", run)
	if err != nil || Verdict(o) != nil {
		t.Fatal(o, err, Verdict(o))
	}
	want := []string{
		"/usr/bin/systemctl show fwupd.service --no-pager --property=LoadState,ActiveState,SubState,Result,Type,TriggeredBy,Job,ExecMainCode,ExecMainStatus,ExecMainStartTimestampMonotonic,ExecMainExitTimestampMonotonic",
		"/usr/bin/journalctl --no-pager --quiet --boot=0 --output=json --output-fields=MESSAGE_ID,JOB_TYPE,JOB_RESULT,INVOCATION_ID _PID=1 UNIT=fwupd.service",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("%q", calls)
	}
	for _, bad := range []string{"", "-x.service", "a b.service", "fwupd.timer", "../x.service", "x.service\n", "--all.service", "a=b.service"} {
		calls = nil
		if _, err := Observe(bad, run); err == nil || calls != nil {
			t.Errorf("%q: observed", bad)
		}
	}
	for _, good := range []string{"fwupd.service", "getty@tty1.service", `systemd-fsck@dev-disk-by\x2duuid-1.service`, "user-runtime-dir@1000.service"} {
		if !ValidName(good) {
			t.Errorf("%q refused", good)
		}
	}
	boom := errors.New("boom")
	if _, err := Observe("fwupd.service", func(string, ...string) ([]byte, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, err := Observe("fwupd.service", func(bin string, _ ...string) ([]byte, error) {
		if bin == "/usr/bin/journalctl" {
			return nil, boom
		}
		return []byte(show), nil
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
}

func TestStopped(t *testing.T) {
	obs := map[string]Observation{"fwupd.service": fwupd()}
	var reads []string
	observe := func(s string) (Observation, error) {
		reads = append(reads, s)
		if o, ok := obs[s]; ok {
			return o, nil
		}
		return Observation{}, errors.New("unknown unit")
	}
	ours := func(s string) bool { return s == "ours.service" }
	before := []string{"a.service", "fwupd.service", "ours.service", "z.service"}
	idle, err := Stopped(before, []string{"a.service", "new.service", "z.service"}, ours, observe)
	if err != nil || !reflect.DeepEqual(idle, []string{"fwupd.service"}) || !reflect.DeepEqual(reads, []string{"fwupd.service"}) {
		t.Fatal(idle, err, reads)
	}
	// Nothing stopped: an empty (not nil) list, nothing observed.
	reads = nil
	if idle, err = Stopped(before, before, ours, observe); err != nil || idle == nil || len(idle) != 0 || reads != nil {
		t.Fatal(idle, err, reads)
	}
	// Any other stop refuses with the W6 line's prefix and the reason.
	_, err = Stopped(before, []string{"fwupd.service", "z.service"}, ours, observe)
	if err == nil || !strings.HasPrefix(err.Error(), "unrelated running service stopped: a.service (not a clean idle exit: ") {
		t.Fatal(err)
	}
	o := fwupd()
	o.Props.Result = "signal"
	obs["fwupd.service"] = o
	if _, err = Stopped(before, []string{"a.service", "z.service"}, ours, observe); err == nil || !strings.Contains(err.Error(), `unit result "signal"`) {
		t.Fatal(err)
	}
}
