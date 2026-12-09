package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"io"
	"time"
)

func checkpointTransitionLaunchCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("checkpoint-transition-resume", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("config", "", "protected installed configuration")
	checkpoint := f.String("checkpoint", "", "exact admitted checkpoint")
	hash := f.String("command-sha256", "", "exact admitted command hash")
	if f.Parse(args) != nil || f.NArg() != 0 || *path == "" || len(*checkpoint) != 32 || len(*hash) != 64 {
		return errors.New("transition resume requires --config, --checkpoint and --command-sha256")
	}
	cfg, err := nodeclient.LoadConfig(*path)
	if err != nil {
		return errors.New("invalid installed node configuration")
	}
	if cfg.HelperSocket == "" || cfg.ExpectedNodeID == "" {
		return errors.New("installed helper and node identity required")
	}
	c, err := nodeclient.Open(cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetCheckpointRuntime(nodeclient.CheckpointRuntime{TransitionResumePrepare: localhelper.PrepareTransitionResume, TransitionResumeExecute: localhelper.ExecuteTransitionResume, TransitionResumeLookup: localhelper.LookupTransitionResume})
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	if err = c.DeliverTransitionResume(ctx, *checkpoint, *hash); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"version": 1, "checkpoint_id": *checkpoint, "command_sha256": *hash, "delivery_completed": true})
}
