package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

const installedCredentials = "/run/credentials/shapebox-node.service/"
const installedNodeConfig = installedCredentials + "node.json"

func openNodeCommand(command, path string, ensure bool, cfg nodeclient.Config) (*nodeclient.Client, bool, error) {
	if command == "run" && path == installedNodeConfig {
		if !ensure || cfg.ServerCAFile != installedCredentials+"server-ca.pem" || cfg.NodeCAFile != installedCredentials+"node-ca.pem" || cfg.TicketFile != installedCredentials+"ticket" || cfg.StateDirectory != "/var/lib/shapebox-node" || cfg.HelperSocket != "/run/shapebox-helper/helper.sock" {
			return nil, false, errors.New("invalid installed node service configuration")
		}
		return nodeclient.OpenService(cfg)
	}
	client, err := nodeclient.Open(cfg)
	return client, false, err
}

// Keep the first accepted result for the ordinary reconciliation and cadence
// logic. Do not send a second heartbeat or rotate in that iteration.
type serviceHeartbeat struct {
	started time.Time
	result  error
}

func controlledHeartbeat(ctx context.Context, out io.Writer, start func(context.Context) error) (serviceHeartbeat, error) {
	step, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	if _, err := fmt.Fprintln(out, "Controlled node startup awaiting installer verification"); err != nil {
		return serviceHeartbeat{}, err
	}
	first := serviceHeartbeat{started: time.Now()}
	first.result = start(step)
	if first.result != nil && !nodeclient.HeartbeatAccepted(first.result) {
		return serviceHeartbeat{}, first.result
	}
	if step.Err() != nil {
		return serviceHeartbeat{}, step.Err()
	}
	return first, nil
}
