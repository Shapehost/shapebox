// Private pre-decision diagnostic for one lab installation. No file output.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/nodeteardown"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

const runID = "service-split-369368dfb1a4"
const revision = "ee32dee60912ed2422a58d27bf6ab55bca4196c1"

type report struct {
	Run          string                      `json:"run"`
	Revision     string                      `json:"revision"`
	Status       string                      `json:"status"`
	Reason       string                      `json:"reason,omitempty"`
	Path         string                      `json:"path,omitempty"`
	Applicable   bool                        `json:"applicable"`
	PlanSHA256   string                      `json:"plan_sha256,omitempty"`
	Digest       string                      `json:"digest,omitempty"`
	Scope        string                      `json:"scope,omitempty"`
	Install      nodeteardown.Install        `json:"install"`
	Host         nodeteardown.Host           `json:"host"`
	CP           nodeteardown.CP             `json:"cp"`
	Objects      int                         `json:"objects"`
	Actions      int                         `json:"actions"`
	Unattributed []nodeteardown.Unattributed `json:"unattributed"`
}

func inspect(r *report) bool {
	if len(os.Args) != 1 {
		r.Reason = "no_arguments_permitted"
		return false
	}
	if os.Geteuid() != 0 {
		r.Reason = "root_required"
		return false
	}
	raw, err := nodeteardown.ReadProtectedFile("/opt/agents-cloud-lab/"+runID+"/apply-plan.json", 1<<20)
	if err != nil {
		r.Reason = "unsafe_install_plan"
		return false
	}
	ip, err := serviceinstall.ParsePlan(raw)
	if err != nil || ip.Config.Installer.DataDir != "/var/lib/agents-cloud" {
		r.Reason = "invalid_install_plan"
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	env := nodeteardown.ProductionEnvironment()
	env.Systemctl = nil
	env.RecoverForwarding = nil
	plan, err := nodeteardown.Build(ctx, env, nodeteardown.Input{InstallPlan: ip, InstallPlanFileSHA256: nodeteardown.FileSHA256(raw)})
	if err != nil {
		var refusal *nodeteardown.Refusal
		if errors.As(err, &refusal) {
			r.Reason, r.Path = refusal.Reason, refusal.Path
		} else {
			r.Reason = "observation_failed"
		}
		return false
	}
	b, err := nodeteardown.Encode(plan)
	if err != nil {
		r.Reason = "invalid_plan"
		return false
	}
	r.Status = "planned_not_applicable"
	if plan.Applicable {
		r.Status = "planned"
	}
	r.Applicable, r.PlanSHA256, r.Digest, r.Scope = plan.Applicable, nodeteardown.FileSHA256(b), plan.Digest, plan.Scope
	r.Install, r.Host, r.CP = plan.Install, plan.Host, plan.CP
	r.Objects, r.Actions, r.Unattributed = len(plan.Objects), len(plan.Actions), plan.Unattributed
	return true
}

func main() {
	r := report{Run: runID, Revision: revision, Status: "refused"}
	ok := inspect(&r)
	if json.NewEncoder(os.Stdout).Encode(&r) != nil || !ok {
		os.Exit(2)
	}
}
