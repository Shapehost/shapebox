package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

func ordinaryResumeDisposalCommand(mode string, args []string, out io.Writer) error {
	f := flag.NewFlagSet(mode, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("config", "", "original protected node configuration")
	operation := f.String("operation", "", "exact admitted disposal operation")
	hash := f.String("command-sha256", "", "exact admitted disposal command hash")
	repair := f.String("repair-operation", "", "explicit admitted repair operation")
	if f.Parse(args) != nil || f.NArg() != 0 || *path == "" || len(*operation) != 32 || len(*hash) != 64 || (mode == "ordinary-resume-disposal-repair-deliver" && len(*repair) != 32) || (mode != "ordinary-resume-disposal-repair-deliver" && *repair != "") {
		return errors.New("disposal requires exact --config, --operation, --command-sha256 and repair mode requires --repair-operation")
	}
	cfg, err := nodeclient.LoadConfig(*path)
	if err != nil {
		return errors.New("invalid original node configuration")
	}
	if cfg.HelperSocket == "" || cfg.ExpectedNodeID == "" {
		return errors.New("disposal requires original helper socket and expected node")
	}
	c, err := nodeclient.OpenHistoricalRecovery(cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetCheckpointRuntime(nodeclient.CheckpointRuntime{OrdinaryResumeDisposalPrepare: localhelper.PrepareOrdinaryResumeDisposal, OrdinaryResumeDisposalExecute: localhelper.ExecuteOrdinaryResumeDisposal, OrdinaryResumeDisposalLookup: localhelper.LookupOrdinaryResumeDisposal, OrdinaryResumeDisposalInspect: localhelper.InspectOrdinaryResumeDisposal})
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	if mode == "ordinary-resume-disposal-progress" {
		progress, e := c.InspectOrdinaryResumeDisposal(ctx, *operation, *hash)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(progress)
	}
	if mode == "ordinary-resume-disposal-repair-deliver" {
		err = c.DeliverOrdinaryResumeDisposalRepair(ctx, *operation, *hash, *repair)
	} else {
		err = c.DeliverOrdinaryResumeDisposal(ctx, *operation, *hash)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"version": 1, "phase": "ordinary-resume-disposal", "operation_id": *operation, "command_sha256": *hash, "repair_operation_id": *repair, "delivery_completed": true})
}
