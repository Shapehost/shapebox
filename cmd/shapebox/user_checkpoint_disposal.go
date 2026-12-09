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

func userCheckpointDisposalCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("user "+args[0], flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private authenticated profile")
	ca := f.String("ca-file", "", "custom TLS CA")
	dev := f.Bool("dev-loopback", false, "explicit loopback development HTTP")
	name := f.String("request", "", "stable request name for exact replay")
	project := f.String("project", "", "project ID")
	machine := f.String("machine", "", "machine ID")
	retirement := f.String("retirement-operation", "", "completed retirement operation ID")
	operation := f.String("operation", "", "disposal operation ID")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || *project == "" || *machine == "" {
		return errors.New("disposal requires --project and --machine with typed command flags")
	}
	status := args[0] == "checkpoint-resume-disposal"
	if status {
		if *operation == "" || *name != "" || *retirement != "" {
			return errors.New("checkpoint-resume-disposal requires --operation only")
		}
	} else if *name == "" || *retirement == "" || *operation != "" {
		return errors.New("checkpoint-resume-dispose requires --request and --retirement-operation")
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if e != nil {
		return e
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var result json.RawMessage
	if status {
		result, e = c.CheckpointResumeDisposal(ctx, *project, *machine, *operation)
	} else {
		result, e = c.DisposeCheckpointResume(ctx, *name, *project, *machine, *retirement)
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
