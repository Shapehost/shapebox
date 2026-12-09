//go:build linux

package m3teardown

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/idleexit"
)

const idleInvocation = "e85b5c2f29a54e8695d09a6502a75d00"

// idleExit is fwupd.service after its own idle exit, as lab02 showed it at
// the M5 W6 finish (LAB-56): Type=dbus, inactive/dead with Result success,
// collected (no exec status), and this boot's journal ends with its last
// start job followed by "Deactivated successfully" and "Consumed".
func idleExit() idleexit.Observation {
	return idleexit.Observation{
		Props: idleexit.Props{LoadState: "loaded", ActiveState: "inactive", SubState: "dead", Result: "success", Type: "dbus"},
		Journal: []idleexit.Record{
			{MessageID: idleexit.MessageStarted, JobType: "start", JobResult: "done", InvocationID: idleInvocation},
			{MessageID: idleexit.MessageSuccess, InvocationID: idleInvocation},
			{MessageID: idleexit.MessageResources, InvocationID: idleInvocation},
		},
	}
}

func (f *fixture) receiptBytes() []byte {
	f.t.Helper()
	b, err := os.ReadFile(f.env.path(StateDir + "/" + receiptName))
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

// planWithFwupd plans while fwupd.service runs, then lets it go.
func (f *fixture) planWithFwupd() string {
	f.t.Helper()
	f.host.running = append(f.host.running, "fwupd.service")
	sha, m, err := f.plan(RevocationRevoked, "")
	if err != nil {
		f.t.Fatal(err)
	}
	if !contains(m.RunningServices, "fwupd.service") {
		f.t.Fatal("plan did not record fwupd.service running", m.RunningServices)
	}
	f.host.running = remove(f.host.running, "fwupd.service")
	return sha
}

// The M5 W6 finish: fwupd ran at plan and idle-exited by itself before
// finish. That is recorded, not refused.
func TestFinishRecordsIdleExitedUnrelatedService(t *testing.T) {
	f := newFixture(t)
	sha := f.planWithFwupd()
	f.host.exits = map[string]idleexit.Observation{"fwupd.service": idleExit()}
	r, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertTornDown(r, DatabaseKeep)
	if !reflect.DeepEqual(r.RunningServicesIdleExited, []string{"fwupd.service"}) || len(r.RunningServicesAdded) != 0 {
		t.Fatalf("idle exited %v added %v", r.RunningServicesIdleExited, r.RunningServicesAdded)
	}
	// Only the stopped unrelated service was observed: never the
	// installation's own units, never one still running.
	if !reflect.DeepEqual(f.host.exitReads, []string{"fwupd.service"}) {
		t.Fatalf("observed %v", f.host.exitReads)
	}
	b := f.receiptBytes()
	var raw map[string]json.RawMessage
	if err = json.Unmarshal(b, &raw); err != nil || string(raw["unrelated_running_services_idle_exited"]) != `["fwupd.service"]` {
		t.Fatalf("receipt field %s %v", raw["unrelated_running_services_idle_exited"], err)
	}
	// A strict reader (m5purge's and m3purge's decodeStrict) takes it.
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var back Receipt
	if err = d.Decode(&back); err != nil || !reflect.DeepEqual(back.RunningServicesIdleExited, r.RunningServicesIdleExited) {
		t.Fatal(back.RunningServicesIdleExited, err)
	}
	// A rerun with fwupd running again (its next timer run) returns the
	// written receipt unchanged.
	f.host.running = append(f.host.running, "fwupd.service")
	again, err := f.apply(sha)
	if err != nil || !bytes.Equal(canonical(again), canonical(r)) || !bytes.Equal(f.receiptBytes(), b) {
		t.Fatal("replay changed the receipt", err)
	}
}

// Without an idle exit the receipt carries no idle-exited key, so it is the
// format written before the field existed (the W6 receipt): readers built
// before LAB-56 still take it.
func TestFinishReceiptOmitsEmptyIdleExited(t *testing.T) {
	f := newFixture(t)
	sha := f.planWithFwupd()
	f.host.running = append(f.host.running, "fwupd.service")
	r, err := f.apply(sha)
	if err != nil {
		t.Fatal(err)
	}
	if r.RunningServicesIdleExited == nil || len(r.RunningServicesIdleExited) != 0 || len(f.host.exitReads) != 0 {
		t.Fatalf("idle exited %#v reads %v", r.RunningServicesIdleExited, f.host.exitReads)
	}
	b := f.receiptBytes()
	if bytes.Contains(b, []byte("idle_exited")) {
		t.Fatal("empty idle-exited list written")
	}
	// The W6 receipt (no field) still decodes strictly.
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var back Receipt
	if err = d.Decode(&back); err != nil || back.RunningServicesIdleExited != nil {
		t.Fatal(back.RunningServicesIdleExited, err)
	}
}

// Every other way a plan-time unrelated service can be gone still refuses,
// before the receipt, with the W6 line; a later rerun with the service
// running again completes.
func TestFinishRefusesUncleanStopOfUnrelatedService(t *testing.T) {
	stopJob := func(o *idleexit.Observation) {
		o.Journal = []idleexit.Record{
			{MessageID: idleexit.MessageStarted, JobType: "start", JobResult: "done", InvocationID: idleInvocation},
			{MessageID: idleexit.MessageStopping, JobType: "stop", InvocationID: idleInvocation},
			{MessageID: idleexit.MessageSuccess, InvocationID: idleInvocation},
			{MessageID: idleexit.MessageStopped, JobType: "stop", JobResult: "done", InvocationID: idleInvocation},
		}
	}
	cases := map[string]func(*idleexit.Observation){
		"stopped by a job": stopJob,
		"killed": func(o *idleexit.Observation) {
			o.Props.ActiveState, o.Props.SubState, o.Props.Result = "failed", "failed", "signal"
		},
		"failed exit": func(o *idleexit.Observation) {
			o.Props.ExecMainStart, o.Props.ExecMainExit, o.Props.ExecMainCode, o.Props.ExecMainStatus = 1, 2, 1, 1
		},
		"signal exit": func(o *idleexit.Observation) {
			o.Props.ExecMainStart, o.Props.ExecMainExit, o.Props.ExecMainCode, o.Props.ExecMainStatus = 1, 2, 2, 15
		},
		"not on demand": func(o *idleexit.Observation) { o.Props.Type = "notify" },
		"restarting":    func(o *idleexit.Observation) { o.Props.Job = "88" },
		"unit unknown":  nil,
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			sha := f.planWithFwupd()
			if mutate != nil {
				o := idleExit()
				mutate(&o)
				f.host.exits = map[string]idleexit.Observation{"fwupd.service": o}
			}
			_, err := f.apply(sha)
			if err == nil || !strings.HasPrefix(err.Error(), "unrelated running service stopped: fwupd.service (not a clean idle exit: ") {
				t.Fatal(err)
			}
			if ok, _ := exists(f.env.path(StateDir + "/" + receiptName)); ok {
				t.Fatal("receipt written despite the refusal")
			}
			f.host.running = append(f.host.running, "fwupd.service")
			r, err := f.apply(sha)
			if err != nil {
				t.Fatal(err)
			}
			f.assertTornDown(r, DatabaseKeep)
			if len(r.RunningServicesIdleExited) != 0 {
				t.Fatal(r.RunningServicesIdleExited)
			}
		})
	}
}
