package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/localhelper"
	"github.com/ccycv/agents-cloud/internal/nodeclient"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "node agent failed:", err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) > 0 && (args[0] == "helper" || args[0] == "doctor" || args[0] == "smoke" || args[0] == "smoke-inspect" || args[0] == "smoke-fence") {
		return helperCommand(args, os.Stdout)
	}
	if len(args) == 0 || (args[0] != "enroll" && args[0] != "heartbeat" && args[0] != "run" && args[0] != "rotate" && args[0] != "qualification-recover" && args[0] != "receive-command") {
		return errors.New("use enroll, heartbeat, rotate, qualification-recover, receive-command or run --config FILE")
	}
	flags := flag.NewFlagSet("node-agent", flag.ContinueOnError)
	path := flags.String("config", "", "protected node configuration")
	ensure := flags.Bool("ensure-enrolled", false, "enroll a new identity before running")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 || (*ensure && args[0] != "run") {
		return errors.New("configuration required")
	}
	cfg, err := nodeclient.LoadConfig(*path)
	if err != nil {
		return errors.New("invalid node configuration")
	}
	client, err := nodeclient.Open(cfg)
	if err != nil {
		return err
	}
	defer client.Close()
	client.SetHelperProbe(func(ctx context.Context, path string) (string, error) {
		response, err := localhelper.Probe(ctx, path)
		if err != nil {
			return "", err
		}
		return string(response.Snapshot.Status), nil
	})
	client.SetQualificationHelpers(localhelper.Generation, func(ctx context.Context, path, id string) (hostruntime.Receipt, error) {
		r, e := localhelper.Smoke(ctx, path, id)
		return r.Receipt, e
	})
	client.SetQualificationLookup(func(ctx context.Context, path, id string) (hostruntime.Receipt, bool, error) {
		r, e := localhelper.Lookup(ctx, path, id)
		if e != nil {
			return hostruntime.Receipt{}, false, e
		}
		if r.Receipt == nil {
			return hostruntime.Receipt{}, false, nil
		}
		return *r.Receipt, r.Found, nil
	})
	client.SetQualificationFence(localhelper.Fence)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if args[0] == "receive-command" {
		receipt, e := client.ReceiveCommand(ctx)
		if e != nil {
			return e
		}
		result := map[string]any{"received": receipt != nil}
		if receipt != nil {
			result["receipt"] = receipt
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	if args[0] == "qualification-recover" {
		return client.RecoverQualification(ctx)
	}
	if args[0] == "enroll" {
		if err = client.Enroll(ctx); err != nil {
			return err
		}
		fmt.Println("Node enrolled; validation remains required")
		return nil
	}
	if args[0] == "rotate" {
		return client.Rotate(ctx)
	}
	backoff := time.Second
	needsEnrollment := *ensure
	for {
		if needsEnrollment {
			err = client.EnsureEnrolled(ctx)
			if err == nil {
				needsEnrollment = false
			}
		}
		if args[0] == "run" && err == nil {
			var due bool
			due, err = client.RotationDue()
			if err == nil && due {
				err = client.Rotate(ctx)
			}
		}
		if err == nil {
			err = client.Heartbeat(ctx)
		}
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && (args[0] != "run" || !nodeclient.Retryable(err)) {
			return err
		}
		wait := 30 * time.Second
		if err != nil {
			fmt.Fprintln(os.Stderr, "Control plane unavailable; retrying with bounded backoff")
			wait = backoff
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		} else {
			fmt.Println("Heartbeat accepted")
			backoff = time.Second
		}
		if args[0] == "heartbeat" {
			return nil
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		err = nil
	}
}
