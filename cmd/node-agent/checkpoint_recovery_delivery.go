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

func checkpointRecoveryDeliveryCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("checkpoint-recovery-deliver", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("config", "", "original protected node configuration")
	phase := f.String("phase", "", "resume-retirement or resume-disposal")
	operation := f.String("operation", "", "exact admitted recovery operation")
	hash := f.String("command-sha256", "", "exact admitted command hash")
	if f.Parse(args) != nil || f.NArg() != 0 || *path == "" || (*phase != "resume-retirement" && *phase != "resume-disposal") || len(*operation) != 32 || len(*hash) != 64 {
		return errors.New("recovery delivery requires --config, --phase, --operation and --command-sha256")
	}
	cfg, e := nodeclient.LoadConfig(*path)
	if e != nil {
		return errors.New("invalid original node configuration")
	}
	if cfg.HelperSocket == "" || cfg.ExpectedNodeID == "" {
		return errors.New("recovery requires original helper socket and expected node identity")
	}
	c, e := nodeclient.OpenHistoricalRecovery(cfg)
	if e != nil {
		return e
	}
	defer c.Close()
	// No ordinary runtime callbacks or worker loop are installed, even when the
	// original configuration enables all reconciliation and qualification flags.
	c.SetCheckpointRuntime(nodeclient.CheckpointRuntime{ResumeRetirementPrepare: localhelper.PrepareCheckpointResumeRetirement, ResumeRetirementExecute: localhelper.RetireCheckpointResume, ResumeRetirementLookup: localhelper.LookupCheckpointResumeRetirement, ResumeRetirementRefusalLookup: localhelper.LookupCheckpointResumeRetirementRefusal, ResumeDisposalPrepare: localhelper.PrepareCheckpointResumeDisposal, ResumeDisposalExecute: localhelper.DisposeCheckpointResume, ResumeDisposalLookup: localhelper.LookupCheckpointResumeDisposal})
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	if e = c.DeliverHistoricalCheckpoint(ctx, *phase, *operation, *hash); e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(map[string]any{"version": 1, "phase": *phase, "operation_id": *operation, "command_sha256": *hash, "delivery_completed": true})
}
