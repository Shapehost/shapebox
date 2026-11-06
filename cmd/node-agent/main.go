package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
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
	if len(args) == 0 || (args[0] != "enroll" && args[0] != "heartbeat" && args[0] != "run") {
		return errors.New("use enroll, heartbeat or run --config FILE")
	}
	flags := flag.NewFlagSet("node-agent", flag.ContinueOnError)
	path := flags.String("config", "", "protected node configuration")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if args[0] == "enroll" {
		if err = client.Enroll(ctx); err != nil {
			return err
		}
		fmt.Println("Node enrolled; validation remains required")
		return nil
	}
	for {
		if err = client.Heartbeat(ctx); err != nil {
			return err
		}
		fmt.Println("Heartbeat accepted; node remains Validating")
		if args[0] == "heartbeat" {
			return nil
		}
		timer := time.NewTimer(30 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
