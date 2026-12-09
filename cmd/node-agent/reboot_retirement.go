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

func rebootRecoveryCommand(args []string, out io.Writer) error {
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	config := flags.String("config", "", "protected original-node configuration")
	operation := flags.String("operation", "", "immutable CP retirement operation")
	registration := flags.String("registration", "", "registered root ID")
	hash := flags.String("registration-sha256", "", "exact registered root envelope SHA256")
	if e := flags.Parse(args[1:]); e != nil {
		return e
	}
	if flags.NArg() != 0 || *config == "" {
		return errors.New("recovery command requires --config")
	}
	cfg, e := nodeclient.LoadConfig(*config)
	if e != nil {
		return e
	}
	client, e := nodeclient.Open(cfg)
	if e != nil {
		return e
	}
	defer client.Close()
	budget := 40 * time.Second
	if args[0] == "reboot-retire-prepared" || args[0] == "reboot-collect" {
		budget = 160 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	if args[0] == "reboot-observe" {
		if *operation != "" || *registration != "" || *hash != "" {
			return errors.New("observation takes only config")
		}
		generation, e := localhelper.Generation(ctx, cfg.HelperSocket)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(generation)
	}
	if args[0] == "reboot-confirm" {
		if *registration == "" || *hash == "" || *operation != "" {
			return errors.New("confirmation requires exact registration and hash")
		}
		if e = client.ConfirmRebootRoot(ctx, *registration, *hash, localhelper.Generation); e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(map[string]string{"state": "node_confirmed"})
	}
	if *operation == "" || *registration != "" || *hash != "" {
		return errors.New("retirement requires exact operation")
	}
	if args[0] == "reboot-collect" {
		result, e := client.ExecuteRebootCollection(ctx, *operation, localhelper.Generation, localhelper.RuntimeRebootCollection)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(result)
	}
	if args[0] == "reboot-collect-receipt" {
		receipt, e := client.RebootCollectionReceipt(ctx, *operation)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(receipt)
	}
	if args[0] == "reboot-receipt" {
		receipt, e := client.RebootRetirementReceipt(ctx, *operation)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(receipt)
	}
	if args[0] == "reboot-retire-prepared" {
		result, e := client.ExecutePreparedRebootRetirement(ctx, *operation, localhelper.RuntimePrepareReboot, localhelper.RuntimeCommitReboot)
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(result)
	}
	result, e := client.ExecuteRebootRetirement(ctx, *operation, localhelper.RuntimeRebootRetirement)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
