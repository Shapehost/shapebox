package main

import (
	"fmt"
	"io"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

// logSecurityFloor is the start check of docs/design/release-anti-rollback.md §3.2,
// report only (slice A2): the service logs the refusal an enforcing agent would make
// and keeps starting. The same observation raises the floor when that is due; a failed
// raise is logged and retried at every heartbeat.
func logSecurityFloor(client *nodeclient.Client, out io.Writer) {
	s, err := client.SecurityFloor()
	if m := s.Message(); m != "" {
		fmt.Fprintln(out, m)
	}
	if err != nil {
		fmt.Fprintln(out, "security floor:", err)
	}
}
