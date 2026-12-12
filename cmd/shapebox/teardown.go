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

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeteardown"
	"github.com/shapehost/shapebox/internal/serviceinstall"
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
	CPBinding    string `json:"cp_binding,omitempty"`
	Scope        string `json:"scope"`
}

var sha256Text = regexp.MustCompile(`^[0-9a-f]{64}$`)

// nodeTeardownPlan is `shapebox node teardown-plan` (CKP-02 T1/T2). It is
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
	requestPath := flags.String("inventory-request", "", "optional protected reboot inventory request; the reader then decides a workspace with owners or reader-only root children")
	requestPin := flags.String("inventory-request-sha256", "", "exact SHA-256 of --inventory-request")
	decisionPath := flags.String("decision", "", "optional protected CP decision record (only use: lab_drill is accepted)")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *planPath == "" || *output == "" || (*requestPath == "") != (*requestPin == "") {
		report.Reason = "invalid_arguments"
		return errors.New("teardown-plan requires --install-plan FILE --output NEWFILE [--decision FILE] [--inventory-request FILE --inventory-request-sha256 SHA]")
	}
	if os.Geteuid() != 0 {
		report.Reason = "root_required"
		return errors.New("teardown-plan requires root")
	}
	in, err := teardownInputs(*planPath, *requestPath, *requestPin, *decisionPath, &env, &report.Reason, &report.Path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	ip := in.InstallPlan
	plan, err := nodeteardown.Build(ctx, env, in)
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
	report.Shape, report.Enrollment, report.CPBinding = plan.Install.Shape, plan.CP.Enrollment, plan.CP.Binding
	report.Objects, report.Actions, report.Unattributed = len(plan.Objects), len(plan.Actions), len(plan.Unattributed)
	return nil
}

// teardownInputs reads the protected inputs teardown-plan and teardown-apply
// share: the install plan, the optional pinned inventory request and the
// optional CP decision record (whose file SHA-256 the plan binds).
func teardownInputs(planPath, requestPath, requestPin, decisionPath string, env *nodeteardown.Environment, reason, path *string) (nodeteardown.Input, error) {
	var in nodeteardown.Input
	raw, err := nodeteardown.ReadProtectedFile(planPath, 1<<20)
	if err != nil {
		*reason, *path = "unsafe_install_plan", planPath
		return in, err
	}
	ip, err := serviceinstall.ParsePlan(raw)
	if err != nil {
		*reason, *path = nodeteardown.RefusalInvalidInstallPlan, planPath
		return in, err
	}
	in.InstallPlan, in.InstallPlanFileSHA256 = ip, nodeteardown.FileSHA256(raw)
	if requestPath != "" {
		if !sha256Text.MatchString(requestPin) {
			*reason = "invalid_arguments"
			return in, errors.New("inventory request pin must be 64 lowercase hex characters")
		}
		b, err := nodeteardown.ReadProtectedFile(requestPath, 4<<20)
		if err != nil || nodeteardown.FileSHA256(b) != requestPin {
			*reason, *path = nodeteardown.RefusalInventoryRequestShape, requestPath
			return in, errors.New("inventory request unreadable or pin mismatch")
		}
		var q hostruntime.RecoveryInventoryRequest
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if d.Decode(&q) != nil || d.Decode(&struct{}{}) != io.EOF {
			*reason, *path = nodeteardown.RefusalInventoryRequestShape, requestPath
			return in, errors.New("invalid inventory request")
		}
		env.InventoryRequest, env.InventoryRequestSHA256 = &q, requestPin
	}
	if decisionPath != "" {
		b, err := nodeteardown.ReadProtectedFile(decisionPath, nodeteardown.MaxDecisionBytes)
		if err != nil {
			*reason, *path = nodeteardown.RefusalInvalidDecision, decisionPath
			return in, err
		}
		d, err := nodeteardown.DecodeDecision(b)
		if err != nil {
			var r *nodeteardown.Refusal
			*reason, *path = nodeteardown.RefusalInvalidDecision, decisionPath
			if errors.As(err, &r) {
				*reason = r.Reason
			}
			return in, err
		}
		in.Decision, in.DecisionSHA256 = &d, nodeteardown.FileSHA256(b)
	}
	return in, nil
}

// teardownApplyReport is teardown-apply's only stdout output.
type teardownApplyReport struct {
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	Path       string `json:"path,omitempty"`
	PlanSHA256 string `json:"plan_sha256,omitempty"`
	Receipt    string `json:"receipt,omitempty"`
	Digest     string `json:"receipt_digest,omitempty"`
	Archived   int    `json:"archived,omitempty"`
	Steps      int    `json:"steps,omitempty"`
	Forwarding string `json:"forwarding,omitempty"`
	CP         string `json:"cp"`
	Use        string `json:"use"`
	Scope      string `json:"scope"`
}

// nodeTeardownApply is `shapebox node teardown-apply` (CKP-02 T3). LAB ONLY
// (Q4 was decided 2026-12-05, U3; production use is a later code slice): the plan must bind a reviewed decision record
// with use "lab_drill", and the receipt reports cp_unverified.
func nodeTeardownApply(args []string, out io.Writer) error {
	report := teardownApplyReport{Status: "refused", Scope: nodeteardown.PlanScope, CP: nodeteardown.VerificationCPUnverified, Use: nodeteardown.UseLabDrill}
	err := runTeardownApply(args, &report, nodeteardown.ProductionEnvironment())
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if e := encoder.Encode(report); e != nil && err == nil {
		err = e
	}
	return err
}

func runTeardownApply(args []string, report *teardownApplyReport, env nodeteardown.Environment) error {
	flags := flag.NewFlagSet("teardown-apply", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	planFile := flags.String("plan", "", "reviewed teardown plan file")
	planPin := flags.String("plan-sha256", "", "exact SHA-256 of --plan")
	confirm := flags.String("confirm", "", "the hostname the plan names")
	installPlan := flags.String("install-plan", "", "protected install plan the teardown plan was built from")
	decisionPath := flags.String("decision", "", "the CP decision record the plan binds")
	requestPath := flags.String("inventory-request", "", "the inventory request the plan binds, if any")
	requestPin := flags.String("inventory-request-sha256", "", "exact SHA-256 of --inventory-request")
	check := flags.Bool("check", false, "run every identity check under the lock and change nothing")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *planFile == "" || *installPlan == "" || *decisionPath == "" || *confirm == "" || !sha256Text.MatchString(*planPin) || (*requestPath == "") != (*requestPin == "") {
		report.Reason = "invalid_arguments"
		return errors.New("teardown-apply requires --plan FILE --plan-sha256 SHA --confirm HOSTNAME --install-plan FILE --decision FILE [--inventory-request FILE --inventory-request-sha256 SHA] [--check]")
	}
	report.PlanSHA256 = *planPin
	if os.Geteuid() != 0 {
		report.Reason = "root_required"
		return errors.New("teardown-apply requires root")
	}
	planBytes, err := nodeteardown.ReadProtectedFile(*planFile, nodeteardown.MaxPlanBytes)
	if err != nil {
		report.Reason, report.Path = "unsafe_plan", *planFile
		return err
	}
	in, err := teardownInputs(*installPlan, *requestPath, *requestPin, *decisionPath, &env, &report.Reason, &report.Path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	res, err := nodeteardown.Apply(ctx, env, nodeteardown.ApplyInput{Input: in, PlanBytes: planBytes, PlanSHA256: *planPin, Confirm: *confirm, Check: *check})
	if err != nil {
		var refusal *nodeteardown.Refusal
		report.Reason = nodeteardown.RefusalObservationFailed
		if errors.As(err, &refusal) {
			report.Reason, report.Path = refusal.Reason, refusal.Path
		}
		return err
	}
	report.Status = res.Status
	if r := res.Receipt; r != nil {
		report.Receipt, report.Digest, report.Archived, report.Steps, report.Forwarding = res.ReceiptPath, r.Digest, len(r.Archived), len(r.Steps), r.Forwarding
	}
	return nil
}

// nodeTeardownVerify is `shapebox node teardown-verify --receipt FILE`. It
// writes nothing.
func nodeTeardownVerify(args []string, out io.Writer) error {
	report := nodeteardown.VerifyReport{Status: "refused", Problems: []string{}}
	err := runTeardownVerify(args, &report, nodeteardown.ProductionEnvironment())
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if e := encoder.Encode(report); e != nil && err == nil {
		err = e
	}
	return err
}

func runTeardownVerify(args []string, report *nodeteardown.VerifyReport, env nodeteardown.Environment) error {
	flags := flag.NewFlagSet("teardown-verify", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	receipt := flags.String("receipt", "", "teardown receipt")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *receipt == "" {
		report.Problems = []string{"invalid_arguments"}
		return errors.New("teardown-verify requires --receipt FILE")
	}
	if os.Geteuid() != 0 {
		report.Problems = []string{"root_required"}
		return errors.New("teardown-verify requires root")
	}
	b, err := nodeteardown.ReadProtectedFile(*receipt, nodeteardown.MaxReceiptBytes)
	if err != nil {
		report.Problems = []string{"unsafe_receipt"}
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, err := nodeteardown.Verify(ctx, env, b)
	*report = r
	if report.Problems == nil {
		report.Problems = []string{}
	}
	return err
}
