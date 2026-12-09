// Command lab-m5-purge is the one-run, allowlisted purge of the secret files
// that an M5 teardown (internal/m3teardown revision r4) archived on lab02
// (M5-H9 = archive then purge): the M-A, M-B, M-C and M-D abandon
// teardowns ("m-a", "m-b", "m-c": M-C on r4's accept-loss route, with no
// lab filesystem archive; "m-d", with two required lab files) and, once its
// values are pinned, the W6 teardown of the REV_S5 reinstall ("w6"). See
// internal/m5purge and docs/runbooks/m5-lab02-installed-transition.md, section "M5-H9: purge of
// the archived secrets".
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/m5purge"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, m5purge.Production); err != nil {
		fmt.Fprintln(os.Stderr, "lab-m5-purge:", err)
		os.Exit(1)
	}
}

const usage = "usage: lab-m5-purge allowlist --teardown NAME | plan --teardown NAME --manifest-sha256 SHA --anchors A,B,C,D | apply --teardown NAME --plan-sha256 SHA"

type removalRow struct {
	Index  int    `json:"index"`
	Class  string `json:"class"`
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Mode   string `json:"mode"`
	Size   int64  `json:"size"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	SHA256 string `json:"sha256"`
	// Set by apply only.
	AbsentAtResume *bool `json:"absent_at_resume,omitempty"`
}

func row(r m5purge.Removal) removalRow {
	return removalRow{r.Index, r.Class, r.Path, r.Record.Kind, r.Record.UID, r.Record.GID, fmt.Sprintf("%04o", r.Record.Mode), r.Record.Size, r.Record.Device, r.Record.Inode, r.PrintableSHA(), nil}
}

func names(m map[string]m5purge.Record) []string {
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func run(args []string, out io.Writer, production func(*m5purge.Teardown) *m5purge.Env) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	mode := args[0]
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	teardown := flags.String("teardown", "", "the bound teardown: "+strings.Join(teardownNames(), " or "))
	manifest := flags.String("manifest-sha256", "", "reviewed teardown manifest sha256")
	anchors := flags.String("anchors", "", "the teardown report's four anchors, comma-separated")
	plan := flags.String("plan-sha256", "", "reviewed purge plan sha256")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errors.New("invalid arguments")
	}
	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	only := func(required ...string) error {
		required = append(required, "teardown")
		want := map[string]bool{}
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
	pick := func() (*m5purge.Env, error) {
		t, err := m5purge.Lookup(*teardown)
		if err != nil {
			return nil, err
		}
		return production(t), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	enc := json.NewEncoder(out)
	switch mode {
	case "allowlist":
		if err := only(); err != nil {
			return err
		}
		env, err := pick()
		if err != nil {
			return err
		}
		m5purge.PrintAllowlist(out, env.Teardown)
		return nil
	case "plan":
		if err := only("manifest-sha256", "anchors"); err != nil {
			return err
		}
		env, err := pick()
		if err != nil {
			return err
		}
		m5purge.PrintAllowlist(out, env.Teardown)
		sha, p, err := env.Plan(ctx, m5purge.PlanOptions{ManifestSHA256: *manifest, Anchors: strings.Split(*anchors, ",")})
		if err != nil {
			return err
		}
		rows := []removalRow{}
		for _, r := range p.Removals {
			rows = append(rows, row(r))
		}
		return enc.Encode(planSummary(env.Teardown, sha, p, rows))
	case "apply":
		if err := only("plan-sha256"); err != nil {
			return err
		}
		env, err := pick()
		if err != nil {
			return err
		}
		rc, err := env.Apply(ctx, *plan)
		if err != nil {
			return err
		}
		rows := []removalRow{}
		for _, r := range rc.Removed {
			x := row(r.Removal)
			v := r.AbsentAtResume
			x.AbsentAtResume = &v
			rows = append(rows, x)
		}
		type dirRow struct {
			Path   string   `json:"path"`
			Before []string `json:"before"`
			After  []string `json:"after"`
		}
		var ds []dirRow
		for _, d := range rc.Directories {
			ds = append(ds, dirRow{d.Path, names(d.Before), names(d.After)})
		}
		b, _ := json.Marshal(rc)
		sum := sha256.Sum256(append(b, '\n'))
		return enc.Encode(map[string]any{
			"installation": rc.Installation, "receipt": env.Teardown.StateDir() + "/receipt.json", "receipt_sha256": hex.EncodeToString(sum[:]),
			"plan_sha256": rc.PlanSHA256, "apply_boot_id": rc.ApplyBootID, "removed": rows, "removed_count": len(rows), "directories": ds,
			"anchors_before_sha256": rc.AnchorsBeforeSHA256, "anchors_after_sha256": rc.AnchorsAfterSHA256, "kept_paths": rc.KeptPaths,
			"filesystem_types": rc.FilesystemTypes, "retained_anchors": rc.Retained, "retained_anchors_unchanged": rc.RetainedUnchanged, "teardown_state_unchanged": rc.TeardownStateUnchanged,
			"overwrite": rc.Overwrite, "independent_observation": rc.IndependentObservation,
		})
	}
	return errors.New("unknown mode")
}

// planSummary is the JSON plan prints after the allowlist lines.
func planSummary(t *m5purge.Teardown, sha string, p *m5purge.Plan, rows []removalRow) map[string]any {
	type anchorRow struct {
		Path   string `json:"path"`
		FS     string `json:"filesystem"`
		Paths  int    `json:"paths"`
		SHA256 string `json:"inventory_sha256"`
	}
	var as []anchorRow
	for _, a := range p.Anchors {
		fs := "ext4"
		if a.FSType == m5purge.FSXFS {
			fs = "xfs"
		}
		as = append(as, anchorRow{a.Path, fs, a.Paths, a.InventorySHA256})
	}
	out := map[string]any{
		"installation": p.Installation, "plan": t.StateDir() + "/plan.json", "plan_sha256": sha, "plan_boot_id": p.PlanBootID,
		"teardown": p.Teardown, "removals": rows, "removal_count": len(rows), "kept_secret_like_names": p.KeptSecretLike,
		"kept_guest_data": p.KeptGuestData, "anchors": as, "retained_anchors": p.Retained, "teardown_state_paths": len(p.TeardownState), "applied": false,
	}
	if len(p.RequiredLabFiles) != 0 {
		// m-d: the required lab files, present as plan observed them.
		out["required_lab_files"] = p.RequiredLabFiles
	}
	return out
}

func teardownNames() []string {
	var out []string
	for _, t := range m5purge.Teardowns {
		out = append(out, t.Name)
	}
	return out
}
