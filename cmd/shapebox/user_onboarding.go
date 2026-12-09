package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

func operatorCommand(action string) bool {
	switch action {
	case "nodes", "node-maintenance-plan", "node-maintenance-set", "artifact-policies", "enrollment-ticket", "artifact-policy-register", "template-register", "node-capacity-set", "project-quota-set":
		return true
	}
	return false
}

func userOnboardingCommand(args []string, input io.Reader, out io.Writer) error {
	action := args[0]
	f := flag.NewFlagSet("user "+action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private authenticated user profile")
	ca := f.String("ca-file", "", "custom TLS CA PEM")
	dev := f.Bool("dev-loopback", false, "allow explicit literal loopback HTTP for development")
	name := f.String("request", "", "stable request name; retain for exact replay")
	node := f.String("node", "", "enrolled node ID")
	project := f.String("project", "", "project ID")
	pool := f.String("pool", "", "enrollment pool")
	ttl := f.Int("ttl-seconds", 600, "enrollment lifetime 60..3600 seconds")
	output := f.String("output", "", "new protected enrollment ticket path")
	stdin := f.Bool("spec-stdin", false, "read bounded typed JSON specification from standard input")
	from := f.String("from", "", "expected current maintenance mode (active, draining, cordoned)")
	to := f.String("to", "", "requested maintenance mode (draining, cordoned)")
	limit := f.Int("limit", 0, "nodes: read one page of 1..1000 nodes instead of the whole inventory")
	after := f.String("after", "", "nodes: page cursor (the previous page's next_after)")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 {
		return errors.New("invalid operator command flags")
	}
	if action != "nodes" && (*limit != 0 || *after != "") {
		return errors.New("--limit and --after apply only to nodes")
	}
	if action == "nodes" && (*limit < 0 || *limit > 1000 || *after != "" && *limit == 0) {
		return errors.New("nodes accepts --limit 1..1000 and --after only with --limit")
	}
	read := action == "nodes" || action == "artifact-policies"
	plan := action == "node-maintenance-plan"
	mode := action == "node-maintenance-set"
	ticket := action == "enrollment-ticket"
	if !mode && (*from != "" || *to != "") {
		return errors.New("--from/--to apply only to node-maintenance-set")
	}
	if mode {
		// A compare-and-set transition is its own exact retry; it takes no
		// request name or specification.
		if *node == "" || *from == "" || *to == "" || *name != "" || *project != "" || *pool != "" || *output != "" || *stdin {
			return errors.New("node-maintenance-set requires only --node, --from, --to and connection flags")
		}
	}
	if read && (*name != "" || *node != "" || *project != "" || *pool != "" || *output != "" || *stdin) {
		return errors.New("inventory accepts only connection flags")
	}
	if plan && (*node == "" || *name != "" || *project != "" || *pool != "" || *output != "" || *stdin) {
		return errors.New("node-maintenance-plan requires only --node and connection flags")
	}
	read = read || plan || mode
	if !read && *name == "" {
		return errors.New("operator mutation requires --request")
	}
	if ticket && (*output == "" || *pool == "" || *stdin || *node != "" || *project != "") {
		return errors.New("enrollment requires --pool and --output; no specification or target flags")
	}
	if !read && !ticket && (!*stdin || *pool != "" || *output != "") {
		return errors.New("operator configuration requires --spec-stdin")
	}
	if action != "node-capacity-set" && !plan && !mode && *node != "" || action != "project-quota-set" && *project != "" {
		return errors.New("target flag does not match command")
	}
	timeout := 30 * time.Second
	if action == "nodes" && *limit == 0 {
		// The whole inventory is read page by page.
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var spec []byte
	if *stdin {
		var e error
		spec, e = readBoundedInput(ctx, input, 65537)
		if e != nil || len(spec) > 65536 {
			return errors.New("operator specification exceeds bound or cannot be read")
		}
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if e != nil {
		return e
	}
	defer c.Close()

	if ticket {
		result, e := c.IssueEnrollment(ctx, *name, *pool, *ttl, *output)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(result)
	}
	var result json.RawMessage
	if plan {
		result, e = c.NodeMaintenancePlan(ctx, *node)
	} else if mode {
		result, e = c.SetNodeMaintenanceMode(ctx, *node, *from, *to)
	} else if action == "nodes" && *limit != 0 {
		result, e = c.NodesPage(ctx, *after, *limit)
	} else if read {
		result, e = c.OperatorInventory(ctx, action)
	} else {
		target := *node
		if action == "project-quota-set" {
			target = *project
		}
		result, e = c.ConfigureOperator(ctx, *name, action, target, spec)
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
