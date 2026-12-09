//go:build linux

// lab-create-kill is the lab-only LW4 payload
// (docs/runbooks/lw4-create-family-kills.md, gaps G1 and G2):
//
//	lab-create-kill trigger --lab-confirm RUN --run-id RUN --machine-id ID --product-uuid UUID --boot-id ID
//	    --kill K1..K12 --target helper|node --operation OP --helper-config FILE
//	    [--command ID --node-state DIR] [--timeout 300s]
//	lab-create-kill absence --run-id RUN --machine-id ID --product-uuid UUID --boot-id ID
//	    --operation OP --owner OWN --mode isolated_no_nic|restricted_ipv4_egress --helper-config FILE
//	    [--c0 FILE --metrics-url http://127.0.0.1:PORT/metrics]
//
// Both print one JSON document. trigger signals at most one process per
// invocation; absence never writes.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/createkill"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
)

func main() {
	if e := run(os.Args[1:], os.Stdout, createkill.NewLinuxHost); e != nil {
		fmt.Fprintln(os.Stderr, "lab-create-kill:", e)
		os.Exit(1)
	}
}

// workspace reads $WS from the installed helper's trusted config and its
// fleet profile (runbook G3).
func helperWorkspace(helperConfig string) (string, error) {
	c, e := localhelper.LoadConfig(helperConfig)
	if e != nil || c.SmokeProfileFile == "" {
		return "", errors.New("trusted helper configuration rejected")
	}
	p, e := hostruntime.LoadProfileForInspection(c.SmokeProfileFile)
	if e != nil {
		return "", errors.New("helper profile rejected")
	}
	return p.Workspace, nil
}

func run(args []string, out io.Writer, host func(metrics string) *createkill.LinuxHost) error {
	if len(args) == 0 {
		return errors.New("usage: lab-create-kill trigger|absence …")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(io.Discard)
	confirm := f.String("lab-confirm", "", "")
	runID := f.String("run-id", "", "")
	machine := f.String("machine-id", "", "")
	product := f.String("product-uuid", "", "")
	boot := f.String("boot-id", "", "")
	kill := f.String("kill", "", "")
	target := f.String("target", "", "")
	op := f.String("operation", "", "")
	owner := f.String("owner", "", "")
	mode := f.String("mode", "", "")
	cmd := f.String("command", "", "")
	nodeState := f.String("node-state", "", "")
	helper := f.String("helper-config", "", "")
	c0 := f.String("c0", "", "")
	metrics := f.String("metrics-url", "", "")
	timeout := f.Duration("timeout", 5*time.Minute, "")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 {
		return errors.New("invalid arguments")
	}
	expect := createkill.Identity{MachineID: *machine, ProductUUID: *product, BootID: *boot}
	ws, e := helperWorkspace(*helper)
	if e != nil {
		return e
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	switch args[0] {
	case "trigger":
		if *owner != "" || *mode != "" || *c0 != "" || *metrics != "" {
			return errors.New("absence-only flag given to trigger")
		}
		r, e := createkill.Trigger(host(""), createkill.Request{RunID: *runID, Confirm: *confirm, Expect: expect, Kill: *kill, Target: *target,
			Operation: *op, Command: *cmd, Workspace: ws, NodeState: *nodeState, Timeout: *timeout})
		if r != nil {
			if pe := enc.Encode(r); pe != nil {
				return errors.Join(e, pe)
			}
		}
		return e
	case "absence":
		if *confirm != "" || *kill != "" || *target != "" || *cmd != "" {
			return errors.New("trigger-only flag given to absence")
		}
		h := host(*metrics)
		if id, e := h.Identity(); e != nil || id != expect || expect.MachineID == "" {
			return errors.New("install identity differs")
		}
		var base map[string]float64
		if *c0 != "" {
			raw, e := config.ReadSecret(*c0)
			if e != nil {
				return errors.New("c0 unreadable")
			}
			if base, e = createkill.ReservedCapacity(string(raw)); e != nil {
				return e
			}
			if createkill.ValidMetricsURL(*metrics) != nil {
				return errors.New("c0 needs --metrics-url")
			}
		}
		r, e := createkill.Absence(h, createkill.AbsenceRequest{RunID: *runID, Operation: *op, Owner: *owner, NetworkMode: *mode, Workspace: ws, C0: base})
		if e != nil {
			return e
		}
		return enc.Encode(r)
	}
	return errors.New("unknown subcommand")
}
