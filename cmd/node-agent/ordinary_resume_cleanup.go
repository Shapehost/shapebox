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

func ordinaryResumeCleanupCommand(mode string, args []string, out io.Writer) error {
	f := flag.NewFlagSet(mode, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("config", "", "original protected node configuration")
	operation := f.String("operation", "", "exact admitted cleanup operation")
	hash := f.String("command-sha256", "", "exact admitted cleanup command hash")
	repair := f.String("repair-operation", "", "explicit admitted repair operation")
	if f.Parse(args) != nil || f.NArg() != 0 || *path == "" || len(*operation) != 32 || len(*hash) != 64 || (mode == "ordinary-resume-cleanup-repair-deliver" && len(*repair) != 32) || (mode != "ordinary-resume-cleanup-repair-deliver" && *repair != "") {
		return errors.New("cleanup requires exact --config, --operation, --command-sha256 and repair mode requires --repair-operation")
	}
	cfg, err := nodeclient.LoadConfig(*path)
	if err != nil {
		return errors.New("invalid original node configuration")
	}
	if cfg.HelperSocket == "" || cfg.ExpectedNodeID == "" {
		return errors.New("cleanup requires original helper socket and expected node")
	}
	c, err := nodeclient.OpenHistoricalRecovery(cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetCheckpointRuntime(nodeclient.CheckpointRuntime{OrdinaryResumeCleanupPrepare: localhelper.PrepareOrdinaryResumeCleanup, OrdinaryResumeCleanupExecute: localhelper.ExecuteOrdinaryResumeCleanup, OrdinaryResumeCleanupLookup: localhelper.LookupOrdinaryResumeCleanup, OrdinaryResumeCleanupInspect: localhelper.InspectOrdinaryResumeCleanup})
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	if mode == "ordinary-resume-cleanup-progress" {
		progress, e := c.InspectOrdinaryResumeCleanup(ctx, *operation, *hash)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(progress)
	}
	if mode == "ordinary-resume-cleanup-repair-deliver" {
		err = c.DeliverOrdinaryResumeCleanupRepair(ctx, *operation, *hash, *repair)
	} else {
		err = c.DeliverOrdinaryResumeCleanup(ctx, *operation, *hash)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"version": 1, "phase": "ordinary-resume-cleanup", "operation_id": *operation, "command_sha256": *hash, "repair_operation_id": *repair, "delivery_completed": true})
}
