// Command lab-m5-teardown is revision r4 of the one-run, exact-allowlisted
// lab02 teardown (gap G10): it tears down the M5 installed-transition
// installation (m3teardown.CurrentM5) after the same-boot helper handoff and
// checkpoint transition, including the lab filesystem. See "M. Teardown" in
// docs/runbooks/m5-lab02-installed-transition.md. lab-m3-teardown (r3) is
// unchanged.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ccycv/agents-cloud/internal/m3teardown"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "lab-m5-teardown:", err)
		os.Exit(1)
	}
}

const usage = "usage: lab-m5-teardown allowlist [--abandon NAME] | plan --boot-id ID --revocation revoked|not-reached --database keep|drop [--vmctl-sha256 SHA] [--abandon NAME [--accepted-boot-id ID --boot-acceptance-sha256 SHA [--loss-decision-sha256 SHA]]] | apply --manifest-sha256 SHA [--abandon NAME [--accepted-boot-id ID --boot-acceptance-sha256 SHA [--loss-decision-sha256 SHA]]] | parent-compare --before FILE --after FILE (the accepted boot and the loss decision: a post-reset shape only; --vmctl-sha256: the staged step-03 vmctl of the W6 resume, plan only)"

// newEnv binds the teardown to the real lab host; tests replace it with a
// fake tree. Every argument check runs before it is called.
var newEnv = func() (*m3teardown.Env, error) {
	host, err := m3teardown.NewHost()
	if err != nil {
		return nil, err
	}
	return m3teardown.Production(host), nil
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	mode := args[0]
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	boot := flags.String("boot-id", "", "exact current boot id")
	revocation := flags.String("revocation", "", "revoked or not-reached")
	database := flags.String("database", "", "keep or drop (M5-H8: required, no default)")
	manifest := flags.String("manifest-sha256", "", "reviewed manifest sha256")
	before := flags.String("before", "", "parent observation before teardown")
	after := flags.String("after", "", "parent observation after teardown")
	acceptedBoot := flags.String("accepted-boot-id", "", "the post-reset shape's run boot, accepted in writing by the coordinator (runbook M-C post-reset route, MC-R.1); a post-reset abandon shape only")
	acceptance := flags.String("boot-acceptance-sha256", "", "the SHA-256 of the coordinator's written acceptance of --accepted-boot-id; a post-reset abandon shape only")
	lossDecision := flags.String("loss-decision-sha256", "", "the SHA-256 of the recorded user decision accepting the lab image's loss (runbook M-C post-reset route, accept-loss route); its accept-loss route only")
	vmctl := flags.String("vmctl-sha256", "", "the SHA-256 of the step-03 vmctl staged beside r4 (teardown-run.sh VMCTL_SHA; runbook W6 resume after the M.3 drain refusal); plan of the success path only, the manifest binds it for apply")
	abandon := flags.String("abandon", "", "the abandon mode's shape name (runbook M-D: w5ppp-i5; M-A's w3c-f4, M-B's w5-i2 and M-C's w3pp-e4 and w3pp-e4-cold are records); binds m3teardown.CurrentM5Abandon")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errors.New("invalid arguments")
	}
	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	// The abandon mode is a separate installation binding, chosen by name:
	// the manifest it plans binds the shape, and an apply without the same
	// --abandon (or with it over a success-path manifest) refuses.
	if set["abandon"] {
		if *abandon != m3teardown.CurrentM5Abandon.M5.Abandon.Name {
			return fmt.Errorf("--abandon must name the bound abandon shape %q", m3teardown.CurrentM5Abandon.M5.Abandon.Name)
		}
		m3teardown.Use(m3teardown.CurrentM5Abandon)
	} else {
		m3teardown.Use(m3teardown.CurrentM5)
	}
	// The post-reset shape's boot is a recorded runtime decision, not a pin:
	// plan and apply of an abandon shape with a post-reset (cold) form take
	// the accepted boot and its acceptance digest (both or neither);
	// AcceptBoot refuses them for every shape that runs on its pinned boot.
	if set["accepted-boot-id"] || set["boot-acceptance-sha256"] {
		if !set["accepted-boot-id"] || !set["boot-acceptance-sha256"] {
			return errors.New("--accepted-boot-id and --boot-acceptance-sha256 go together")
		}
		if mode != "plan" && mode != "apply" {
			return fmt.Errorf("%s does not accept --accepted-boot-id", mode)
		}
		if err := m3teardown.AcceptBoot(*acceptedBoot, *acceptance); err != nil {
			return err
		}
	}
	// The accept-loss route's decision digest: plan and apply of the bound
	// shape only; AcceptLoss refuses it for every shape without that route.
	if set["loss-decision-sha256"] {
		if mode != "plan" && mode != "apply" {
			return fmt.Errorf("%s does not accept --loss-decision-sha256", mode)
		}
		if err := m3teardown.AcceptLoss(*lossDecision); err != nil {
			return err
		}
	}
	// The run inputs plan and apply require, from the same rule AcceptBoot
	// and AcceptLoss refuse by (TakesAcceptedBoot, TakesLossDecision): the
	// accepted-boot pair only for a shape with a post-reset form (M-C's
	// w3pp-e4-cold), the loss decision only for its accept-loss route. Every
	// other abandon shape (w3c-f4, w5-i2, w3pp-e4, M-D's w5ppp-i5) and the
	// success path run on their pinned boot and take neither: M-D's r4
	// (dd5c5150…) required the pair for every --abandon, so its w5ppp-i5
	// plan could never parse.
	boots := []string(nil)
	if m3teardown.TakesAcceptedBoot() {
		boots = append(boots, "accepted-boot-id", "boot-acceptance-sha256")
	}
	if m3teardown.TakesLossDecision() {
		boots = append(boots, "loss-decision-sha256")
	}
	only := func(required []string, optional ...string) error {
		want := map[string]bool{}
		for _, n := range optional {
			want[n] = true
		}
		for _, n := range required {
			want[n] = true
			if !set[n] {
				return fmt.Errorf("%s requires --%s", mode, n)
			}
		}
		for n := range set {
			if !want[n] {
				return fmt.Errorf("%s does not accept --%s", mode, n)
			}
		}
		return nil
	}
	// The staged step-03 vmctl's pin: plan of a binding whose step 03 runs
	// it (TakesStagedVMCTL), and nothing else; apply reads it from the
	// reviewed manifest.
	plans := []string{"boot-id", "revocation", "database"}
	if m3teardown.TakesStagedVMCTL() {
		plans = append(plans, "vmctl-sha256")
	}
	if set["vmctl-sha256"] {
		if mode != "plan" {
			return fmt.Errorf("%s does not accept --vmctl-sha256", mode)
		}
		if err := m3teardown.CheckStagedVMCTLPin(*vmctl); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	switch mode {
	case "allowlist":
		if err := only(nil, "abandon"); err != nil {
			return err
		}
		m3teardown.PrintAllowlist(out)
		return nil
	case "parent-compare":
		if err := only([]string{"before", "after"}); err != nil {
			return err
		}
		b, err := readBounded(*before)
		if err != nil {
			return err
		}
		a, err := readBounded(*after)
		if err != nil {
			return err
		}
		c, err := m3teardown.CompareParent(b, a)
		if werr := m3teardown.WriteJSON(out, c); werr != nil {
			return werr
		}
		return err
	case "plan":
		if err := only(append(plans, boots...), "abandon"); err != nil {
			return err
		}
		// M5-H8: an explicit decision; `--database=` is not one.
		if *database != m3teardown.DatabaseKeep && *database != m3teardown.DatabaseDrop {
			return errors.New("--database must be keep or drop (M5-H8 has no default)")
		}
	case "apply":
		if err := only(append([]string{"manifest-sha256"}, boots...), "abandon"); err != nil {
			return err
		}
	default:
		return errors.New("unknown mode")
	}
	env, err := newEnv()
	if err != nil {
		return err
	}
	if mode == "plan" {
		m3teardown.PrintAllowlist(out)
		sha, m, err := env.Plan(ctx, m3teardown.PlanOptions{BootID: *boot, Revocation: *revocation, Database: *database, VMCTLSHA256: *vmctl})
		if err != nil {
			return err
		}
		type row struct {
			Source  string `json:"source"`
			Target  string `json:"target"`
			Present bool   `json:"present"`
			Paths   int    `json:"inventory_paths"`
		}
		rows := []row{}
		for _, e := range m.Entries {
			rows = append(rows, row{e.Source, e.Target, e.Present, len(e.Inventory)})
		}
		return m3teardown.WriteJSON(out, map[string]any{
			"installation": m.Installation, "manifest": m3teardown.StateDir + "/manifest.json", "manifest_sha256": sha, "entries": rows,
			"control_plane_account": m.CPAccount, "relay_project_percent": m.RelayProjectPercent,
			"install_journal": m.Journal, "install_receipts_sha256": m.ReceiptSHA256,
			"control_plane": m.ControlPlane, "revocation": m.Revocation, "revocation_decision": m.Decision,
			"database": m.Database, "ssh_service_active": m.SSHActive,
			"services": m.Services, "helper_delegated_cgroup": m.HelperDelegated, "helper_config_sha256": m.HelperConfigSHA256,
			"install_secret_inputs_unhashed":           m.InstallSecretInputs,
			"orphaned_ownership_after_account_removal": m.OrphanedOwnership, "m5": m.M5, "applied": false,
		})
	}
	r, err := env.Apply(ctx, *manifest)
	if err != nil {
		return err
	}
	return m3teardown.WriteJSON(out, r)
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err == nil && len(b) > 1<<20 {
		err = errors.New("parent observation exceeds bound")
	}
	return b, err
}
