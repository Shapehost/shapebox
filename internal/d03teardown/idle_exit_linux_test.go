//go:build linux

package d03teardown

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/idleexit"
)

const idleInvocation = "e85b5c2f29a54e8695d09a6502a75d00"

// idleExit is an on-demand daemon after its own idle exit (fwupd.service at
// the M5 W6 finish, LAB-56).
func idleExit() idleexit.Observation {
	return idleexit.Observation{
		Props: idleexit.Props{LoadState: "loaded", ActiveState: "inactive", SubState: "dead", Result: "success", Type: "dbus"},
		Journal: []idleexit.Record{
			{MessageID: idleexit.MessageStarted, JobType: "start", JobResult: "done", InvocationID: idleInvocation},
			{MessageID: idleexit.MessageSuccess, InvocationID: idleInvocation},
		},
	}
}

func (f *fixture) planWithFwupd() string {
	f.t.Helper()
	f.host.running = append(f.host.running, "fwupd.service")
	sha := f.plan()
	f.host.running = remove(f.host.running, "fwupd.service")
	return sha
}

func TestFinishRecordsIdleExitedUnrelatedService(t *testing.T) {
	f := newFixture(t)
	sha := f.planWithFwupd()
	f.host.exits = map[string]idleexit.Observation{"fwupd.service": idleExit()}
	r, err := f.env.Apply(context.Background(), sha)
	if err != nil {
		t.Fatal(err)
	}
	f.assertComplete(r)
	if !reflect.DeepEqual(r.RunningServicesIdleExited, []string{"fwupd.service"}) || len(r.RunningServicesAdded) != 0 {
		t.Fatalf("idle exited %v added %v", r.RunningServicesIdleExited, r.RunningServicesAdded)
	}
	// The helper the teardown stopped is never observed.
	if !reflect.DeepEqual(f.host.exitReads, []string{"fwupd.service"}) {
		t.Fatalf("observed %v", f.host.exitReads)
	}
	b, err := os.ReadFile(f.env.path(StateDir + "/" + receiptName))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err = json.Unmarshal(b, &raw); err != nil || string(raw["unrelated_running_services_idle_exited"]) != `["fwupd.service"]` {
		t.Fatalf("receipt field %s %v", raw["unrelated_running_services_idle_exited"], err)
	}
	f.host.running = append(f.host.running, "fwupd.service")
	again, err := f.env.Apply(context.Background(), sha)
	if err != nil || !reflect.DeepEqual(canonical(again), canonical(r)) {
		t.Fatal("replay changed the receipt", err)
	}
}

func TestFinishReceiptOmitsEmptyIdleExited(t *testing.T) {
	f := newFixture(t)
	sha := f.plan()
	r, err := f.env.Apply(context.Background(), sha)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.env.path(StateDir + "/" + receiptName))
	if err != nil || r.RunningServicesIdleExited == nil || len(r.RunningServicesIdleExited) != 0 || bytes.Contains(b, []byte("idle_exited")) {
		t.Fatalf("%#v %v", r.RunningServicesIdleExited, err)
	}
}

func TestFinishRefusesUncleanStopOfUnrelatedService(t *testing.T) {
	cases := map[string]func(*idleexit.Observation){
		"stopped by a job": func(o *idleexit.Observation) {
			o.Journal = append(o.Journal[:1],
				idleexit.Record{MessageID: idleexit.MessageStopping, JobType: "stop", InvocationID: idleInvocation},
				idleexit.Record{MessageID: idleexit.MessageSuccess, InvocationID: idleInvocation},
				idleexit.Record{MessageID: idleexit.MessageStopped, JobType: "stop", JobResult: "done", InvocationID: idleInvocation})
		},
		"killed": func(o *idleexit.Observation) {
			o.Props.ActiveState, o.Props.SubState, o.Props.Result = "failed", "failed", "signal"
		},
		"signal exit": func(o *idleexit.Observation) {
			o.Props.ExecMainStart, o.Props.ExecMainExit, o.Props.ExecMainCode, o.Props.ExecMainStatus = 1, 2, 2, 15
		},
		"not on demand": func(o *idleexit.Observation) { o.Props.Type = "simple" },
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
			_, err := f.env.Apply(context.Background(), sha)
			if err == nil || !strings.HasPrefix(err.Error(), "unrelated running service stopped: fwupd.service (not a clean idle exit: ") {
				t.Fatal(err)
			}
			if ok, _ := exists(f.env.path(StateDir + "/" + receiptName)); ok {
				t.Fatal("receipt written despite the refusal")
			}
			f.host.running = append(f.host.running, "fwupd.service")
			r, err := f.env.Apply(context.Background(), sha)
			if err != nil {
				t.Fatal(err)
			}
			f.assertComplete(r)
		})
	}
}
