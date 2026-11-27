package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/nodeteardown"
	"github.com/ccycv/agents-cloud/internal/serviceinstall"
)

// teardownPlanReport is the command's only stdout output. It carries digests
// and counts, never object contents.
type teardownPlanReport struct {
	Status       string `json:"status"`
	Reason       string `json:"reason,omitempty"`
	Path         string `json:"path,omitempty"`
	Output       string `json:"output,omitempty"`
	PlanSHA256   string `json:"plan_sha256,omitempty"`
	Digest       string `json:"digest,omitempty"`
	Applicable   bool   `json:"applicable"`
	Shape        string `json:"shape,omitempty"`
	Enrollment   string `json:"enrollment,omitempty"`
	Objects      int    `json:"objects,omitempty"`
	Actions      int    `json:"actions,omitempty"`
	Unattributed int    `json:"unattributed"`
	Scope        string `json:"scope"`
}

var sha256Text = regexp.MustCompile(`^[0-9a-f]{64}$`)

// nodeTeardownPlan is `vmctl node teardown-plan` (CKP-02 T1/T2). It is
// read-only: it writes only --output, exclusively, and nothing on a refusal.
func nodeTeardownPlan(args []string, out io.Writer) error {
	report := teardownPlanReport{Status: "refused", Scope: nodeteardown.PlanScope}
	err := runTeardownPlan(args, &report, nodeteardown.ProductionEnvironment())
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if e := encoder.Encode(report); e != nil && err == nil {
		err = e
	}
	return err
}

func runTeardownPlan(args []string, report *teardownPlanReport, env nodeteardown.Environment) error {
	flags := flag.NewFlagSet("teardown-plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	planPath := flags.String("install-plan", "", "protected install plan the installation was applied from")
	output := flags.String("output", "", "new teardown plan file")
	requestPath := flags.String("inventory-request", "", "optional protected reboot inventory request for a workspace with owners")
	requestPin := flags.String("inventory-request-sha256", "", "exact SHA-256 of --inventory-request")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *planPath == "" || *output == "" || (*requestPath == "") != (*requestPin == "") {
		report.Reason = "invalid_arguments"
		return errors.New("teardown-plan requires --install-plan FILE --output NEWFILE [--inventory-request FILE --inventory-request-sha256 SHA]")
	}
	if os.Geteuid() != 0 {
		report.Reason = "root_required"
		return errors.New("teardown-plan requires root")
	}
	raw, err := nodeteardown.ReadProtectedFile(*planPath, 1<<20)
	if err != nil {
		report.Reason = "unsafe_install_plan"
		report.Path = *planPath
		return err
	}
	ip, err := serviceinstall.ParsePlan(raw)
	if err != nil {
		report.Reason = nodeteardown.RefusalInvalidInstallPlan
		report.Path = *planPath
		return err
	}
	if *requestPath != "" {
		if !sha256Text.MatchString(*requestPin) {
			report.Reason = "invalid_arguments"
			return errors.New("inventory request pin must be 64 lowercase hex characters")
		}
		b, err := nodeteardown.ReadProtectedFile(*requestPath, 4<<20)
		if err != nil || nodeteardown.FileSHA256(b) != *requestPin {
			report.Reason = nodeteardown.RefusalInventoryRequestShape
			report.Path = *requestPath
			return errors.New("inventory request unreadable or pin mismatch")
		}
		var q hostruntime.RecoveryInventoryRequest
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if d.Decode(&q) != nil || d.Decode(&struct{}{}) != io.EOF {
			report.Reason = nodeteardown.RefusalInventoryRequestShape
			report.Path = *requestPath
			return errors.New("invalid inventory request")
		}
		env.InventoryRequest, env.InventoryRequestSHA256 = &q, *requestPin
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	plan, err := nodeteardown.Build(ctx, env, nodeteardown.Input{InstallPlan: ip, InstallPlanFileSHA256: nodeteardown.FileSHA256(raw)})
	if err != nil {
		var refusal *nodeteardown.Refusal
		if errors.As(err, &refusal) {
			report.Reason, report.Path = refusal.Reason, refusal.Path
			if refusal.Reason == nodeteardown.RefusalNoInstallation {
				report.Status = nodeteardown.RefusalNoInstallation
				return nil
			}
		} else {
			report.Reason = nodeteardown.RefusalObservationFailed
		}
		return err
	}
	b, err := nodeteardown.Encode(plan)
	if err != nil {
		report.Reason = nodeteardown.RefusalObservationFailed
		return err
	}
	if err = nodeteardown.WritePlanFile(*output, b, nodeteardown.ForbiddenOutputRoots(ip.Config.Installer.DataDir)); err != nil {
		report.Reason = "unsafe_output"
		report.Path = *output
		return err
	}
	report.Status = "planned"
	if !plan.Applicable {
		report.Status = "planned_not_applicable"
	}
	report.Output, report.PlanSHA256, report.Digest, report.Applicable = *output, nodeteardown.FileSHA256(b), plan.Digest, plan.Applicable
	report.Shape, report.Enrollment = plan.Install.Shape, plan.CP.Enrollment
	report.Objects, report.Actions, report.Unattributed = len(plan.Objects), len(plan.Actions), len(plan.Unattributed)
	return nil
}
