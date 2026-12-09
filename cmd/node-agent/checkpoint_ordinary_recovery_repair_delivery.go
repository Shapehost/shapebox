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

func ordinaryRecoveryRepairDeliveryCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("ordinary-resume-recovery-repair-deliver", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("config", "", "original protected node configuration")
	operation := f.String("repair", "", "exact admitted recovery operation")
	hash := f.String("command-sha256", "", "exact admitted command hash")
	if f.Parse(args) != nil || f.NArg() != 0 || *path == "" || len(*operation) != 32 || len(*hash) != 64 {
		return errors.New("recovery delivery requires --config, --repair and --command-sha256")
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
	c.SetCheckpointRuntime(nodeclient.CheckpointRuntime{OrdinaryResumeRecoveryLookup: localhelper.LookupOrdinaryResumeRecovery, OrdinaryRecoveryRepairLookup: localhelper.LookupOrdinaryResumeRecoveryRepair, OrdinaryRecoveryRepairPrepare: localhelper.PrepareOrdinaryResumeRecoveryRepair, OrdinaryRecoveryRepairExecute: localhelper.ExecuteOrdinaryResumeRecoveryRepair})
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	if e = c.DeliverOrdinaryRecoveryRepair(ctx, *operation, *hash); e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(map[string]any{"version": 1, "phase": "ordinary-resume-recovery-repair", "repair_id": *operation, "command_sha256": *hash, "delivery_completed": true})
}
