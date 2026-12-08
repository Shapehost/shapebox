package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"io"
	"time"
)

func retainedPeerCommand(action string, args []string, out io.Writer) error {
	f := flag.NewFlagSet(action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("config", "", "original protected node config")
	operation := f.String("operation", "", "exact original start operation")
	hash := f.String("command-sha256", "", "exact original command hash")
	selected := f.String("admission", "", "exact admitted stop or deletion ID")
	if f.Parse(args) != nil || f.NArg() != 0 || *path == "" || len(*operation) != 32 || len(*hash) != 64 || len(*selected) != 32 {
		return errors.New("retained delivery requires config, operation, command-sha256 and admission")
	}
	cfg, err := nodeclient.LoadConfig(*path)
	if err != nil {
		return errors.New("invalid original node config")
	}
	if cfg.HelperSocket == "" || cfg.ExpectedNodeID == "" {
		return errors.New("installed helper and expected node required")
	}
	c, err := nodeclient.OpenHistoricalRecovery(cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	switch action {
	case "retained-stop-reconcile":
		receipt, err := c.ReconcileRetainedStop(ctx, *operation, *hash, *selected, localhelper.RetainedStopped)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(receipt)
	case "retained-delete-deliver":
		c.SetRuntimeDelete(func(ctx context.Context, socket string, q machines.Command, g executiongrant.Grant, id string) (hostruntime.DeleteReceipt, error) {
			return localhelper.RetainedDelete(ctx, socket, localhelper.RuntimeDeleteRequest{Command: q, Grant: g, DeleteOperationID: id})
		})
		receipt, err := c.DeliverRetainedDeletion(ctx, *operation, *hash, *selected)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(receipt)
	default:
		return errors.New("unsupported retained action")
	}
}
