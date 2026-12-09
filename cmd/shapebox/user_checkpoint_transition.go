package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/shapehost/shapebox/internal/userclient"
	"io"
	"os"
	"path/filepath"
	"time"
)

func transitionUserCommand(s string) bool {
	switch s {
	case "checkpoint-transition-policy-approve", "checkpoint-transition-policy-revoke", "checkpoint-transition-prepare", "checkpoint-transition-resume", "checkpoint-transition-cancel", "checkpoint-transition-terminal", "checkpoint-transition-repair", "checkpoint-transition-no-delivery", "checkpoint-transition-ambiguous", "checkpoint-transition-disposal", "checkpoint-transition-ambiguous-disposal", "checkpoint-transition-predecessor-disposal", "checkpoint-transition-cleanup", "checkpoint-transition-collect", "checkpoint-transition-ownership-observation":
		return true
	}
	return false
}
func userCheckpointTransitionCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("user "+args[0], flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private authenticated profile")
	ca := f.String("ca-file", "", "custom TLS CA")
	dev := f.Bool("dev-loopback", false, "explicit loopback development HTTP")
	name := f.String("request", "", "stable request name")
	project := f.String("project", "", "project ID")
	machine := f.String("machine", "", "machine ID")
	checkpoint := f.String("checkpoint", "", "checkpoint ID for collection/ownership observation")
	path := f.String("input-file", "", "protected absolute JSON input (maximum 64 KiB)")
	policy := f.String("policy", "", "policy ID to revoke")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 {
		return errors.New("invalid typed transition flags")
	}
	lifecycle := args[0] != "checkpoint-transition-policy-approve" && args[0] != "checkpoint-transition-policy-revoke" && args[0] != "checkpoint-transition-prepare"
	observation := args[0] == "checkpoint-transition-ownership-observation"
	checkpointTarget := observation || args[0] == "checkpoint-transition-collect"
	revoke := args[0] == "checkpoint-transition-policy-revoke"
	prepare := args[0] == "checkpoint-transition-prepare"
	if lifecycle {
		if *project == "" || *path == "" || *policy != "" || checkpointTarget && (*checkpoint == "" || *machine != "") || !checkpointTarget && (*machine == "" || *checkpoint != "") || observation && *name != "" || !observation && *name == "" {
			return errors.New("typed transition admission requires exact project, target, protected input and stable request; ownership observation omits request")
		}
	} else if *checkpoint != "" {
		return errors.New("unexpected checkpoint flag")
	} else if revoke {
		if *policy == "" || *name != "" || *path != "" || *project != "" || *machine != "" {
			return errors.New("policy revoke requires only --policy")
		}
	} else if *name == "" || *path == "" || *policy != "" || prepare && (*project == "" || *machine == "") || !prepare && (*project != "" || *machine != "") {
		return errors.New("approval requires --request and --input-file; preparation also requires --project and --machine")
	}
	var raw []byte
	var err error
	if !revoke {
		raw, err = readResumeRetirementInput(*path)
		if err != nil {
			return errors.New("transition input must be an owned protected regular single-link absolute JSON file, at most 65536 bytes")
		}
	}
	c, err := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var result json.RawMessage
	if lifecycle {
		target := *machine
		if checkpointTarget {
			target = *checkpoint
		}
		result, err = c.SubmitCheckpointTransition(ctx, *name, *project, target, args[0], raw)
	} else if revoke {
		result, err = c.RevokeCheckpointTransitionPolicy(ctx, *policy)
	} else if prepare {
		result, err = c.PrepareCheckpointTransition(ctx, *name, *project, *machine, raw)
	} else {
		result, err = c.ApproveCheckpointTransitionPolicy(ctx, *name, raw)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
