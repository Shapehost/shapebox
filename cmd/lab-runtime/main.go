// lab-runtime sends one typed control request to an already-running lab VMM.
// It never launches, terminates, fences or allocates a runtime.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/vmm/firecracker"
)

type options struct {
	socket, action, memoryPath, statePath string
	timeout                               time.Duration
}

func parse(args []string) (options, error) {
	var o options
	flags := flag.NewFlagSet("lab-runtime", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&o.socket, "socket", "", "absolute protected VMM API socket path")
	flags.StringVar(&o.action, "action", "", "inspect, pause, resume, snapshot or load")
	flags.StringVar(&o.memoryPath, "memory-path", "", "absolute jailed memory image path")
	flags.StringVar(&o.statePath, "state-path", "", "absolute jailed device state path")
	flags.DurationVar(&o.timeout, "timeout", 30*time.Second, "total request deadline (maximum 5m)")
	if err := flags.Parse(args); err != nil {
		return o, err
	}
	if flags.NArg() != 0 {
		return o, errors.New("positional arguments are not accepted")
	}
	if !filepath.IsAbs(o.socket) {
		return o, errors.New("--socket must be an absolute Unix socket path")
	}
	if o.timeout <= 0 || o.timeout > 5*time.Minute {
		return o, errors.New("--timeout must be positive and at most 5m")
	}
	switch o.action {
	case "inspect", "pause", "resume":
		if o.memoryPath != "" || o.statePath != "" {
			return o, errors.New("snapshot paths only apply to snapshot/load")
		}
	case "snapshot", "load":
		if o.memoryPath == "" || o.statePath == "" {
			return o, errors.New("snapshot/load require --memory-path and --state-path")
		}
	default:
		return o, errors.New("--action must be inspect, pause, resume, snapshot or load")
	}
	return o, nil
}

func execute(ctx context.Context, args []string, output io.Writer) error {
	o, err := parse(args)
	if err != nil {
		return err
	}
	client, err := firecracker.New(o.socket, o.timeout)
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	if o.action == "snapshot" || o.action == "load" {
		before, inspectErr := client.Inspect(ctx)
		if inspectErr != nil {
			return inspectErr
		}
		expected := "Paused"
		if o.action == "load" {
			expected = "Not started"
		}
		if before.State != expected {
			return fmt.Errorf("%s requires state %q, observed %q", o.action, expected, before.State)
		}
	}
	var result any
	switch o.action {
	case "inspect":
		result, err = client.Inspect(ctx)
	case "pause":
		err = client.Pause(ctx)
	case "resume":
		err = client.Resume(ctx)
	case "snapshot":
		err = client.CreateFullSnapshot(ctx, firecracker.SnapshotPaths{MemoryPath: o.memoryPath, StatePath: o.statePath})
	case "load":
		err = client.LoadSnapshot(ctx, firecracker.LoadSnapshot{MemoryPath: o.memoryPath, StatePath: o.statePath})
	}
	if err != nil {
		return err
	}
	if result == nil {
		after, inspectErr := client.Inspect(ctx)
		if inspectErr != nil {
			return fmt.Errorf("mutation acknowledged but state inspection failed: %w", inspectErr)
		}
		expected := "Paused"
		if o.action == "resume" {
			expected = "Running"
		}
		if after.State != expected {
			return fmt.Errorf("mutation acknowledged but expected %q, observed %q", expected, after.State)
		}
		result = struct {
			Action       string                   `json:"action"`
			Acknowledged bool                     `json:"acknowledged"`
			Instance     firecracker.InstanceInfo `json:"instance"`
		}{o.action, true, after}
	}
	return json.NewEncoder(output).Encode(result)
}

func main() {
	if err := execute(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "lab-runtime:", err)
		os.Exit(1)
	}
}
